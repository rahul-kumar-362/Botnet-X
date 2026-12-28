"""Build a compact, numeric-only CIC-IDS-2017 sample for CPU and Colab runs."""

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd

from core.compat import FLAGS
from core.loader import _clean_label, _transform_raw_df
from core.schema import CIC_COLUMN_MAP, FEATURES, KNOWN_CLASSES, UNSEEN_FAMILIES

LABELS = KNOWN_CLASSES + UNSEEN_FAMILIES
FILES = [
    "Monday-WorkingHours",
    "Tuesday-WorkingHours",
    "Wednesday-workingHours",
    "Thursday-WorkingHours-Morning-WebAttacks",
    "Thursday-WorkingHours-Afternoon-Infilteration",
    "Friday-WorkingHours-Morning",
    "Friday-WorkingHours-Afternoon-PortScan",
    "Friday-WorkingHours-Afternoon-DDos",
]
FILES = [f + ".pcap_ISCX.csv" for f in FILES]
STABLE = [
    c
    for c in FEATURES
    if c not in FLAGS and not c.startswith("init_win_") and not c.endswith("_std")
]
PROFILES = {
    "reference34": FEATURES,
    "shared21": STABLE,
    "windows23": STABLE + ["init_win_fwd", "init_win_bwd"],
}
SEED = 42


def project(frame, profile):
    """Use identical model inputs during fit, calibration, test and shadow scoring."""
    out = frame[PROFILES[profile]].astype(np.float32).astype(np.float64)
    if profile != "reference34":
        out["duration"] = out.duration.clip(lower=0.001)
        packets = (out.fwd_pkts + out.bwd_pkts).clip(lower=1)
        volume = out.fwd_bytes + out.bwd_bytes
        out["pkt_rate"] = packets / out.duration
        out["byte_rate"] = volume / out.duration
        out["avg_pkt_size"] = volume / packets
        out["bytes_ratio"] = out.fwd_bytes / (1 + out.bwd_bytes)
        for side in ("fwd", "bwd"):
            out[side + "_pkt_mean"] = out[side + "_bytes"] / out[side + "_pkts"].clip(
                lower=1
            )
    return out.astype("float32").astype("float64")


def digest(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def sample(path, cap):
    needed = set(CIC_COLUMN_MAP.values()) | {"Label"}
    labels = _clean_label(
        pd.read_csv(
            path, usecols=lambda c: c.strip() == "Label", encoding_errors="replace"
        ).iloc[:, 0]
    )
    unexpected = set(labels) - set(LABELS)
    if unexpected or labels.empty:
        raise ValueError(f"Check the labels in {path.name}: {sorted(unexpected)[:4]}")
    chosen = np.zeros(len(labels), dtype=bool)
    for _, group in labels.groupby(labels):
        indices = group.sample(min(cap, len(group)), random_state=SEED).index
        chosen[indices] = True
    pieces = []
    with pd.read_csv(
        path,
        chunksize=25000,
        usecols=lambda c: c.strip() in needed,
        encoding_errors="replace",
    ) as reader:
        for batch in reader:
            mask = chosen[batch.index]
            if mask.any():
                pieces.append(batch.loc[mask].copy())
    x, y = _transform_raw_df(pd.concat(pieces, ignore_index=True))
    if not np.array_equal(y, labels[chosen].values):
        raise ValueError("CSV rows changed during sampling")
    return x, pd.Categorical(y, categories=LABELS).codes, len(labels)


def prepare(folder, output, cap=20000):
    if not 1000 <= cap <= 100000:
        raise ValueError("Use a cap from 1,000 through 100,000 per file per class")
    paths = {p.name.lower(): p for p in folder.glob("*.csv")}
    missing = [name for name in FILES if name.lower() not in paths]
    if missing:
        raise ValueError(f"Missing CIC-IDS-2017 CSVs: {missing}")
    frames = []
    labels = []
    sources = []
    provenance = []
    for index, name in enumerate(FILES):
        path = paths[name.lower()]
        x, y, count = sample(path, cap)
        print(f"{name}: selected {len(y):,} of {count:,}", flush=True)
        frames.append(x.to_numpy(dtype="float64"))
        labels.append(y)
        sources.append(np.full(len(y), index, dtype="uint8"))
        provenance.append(
            dict(name=name, sha256=digest(path), available=count, selected=len(y))
        )
    meta = dict(
        format="bx06-cic1",
        seed=SEED,
        cap=cap,
        files=provenance,
        features=FEATURES,
        labels=LABELS,
        origin="https://www.unb.ca/cic/datasets/ids-2017.html",
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as f:
        np.savez_compressed(
            f,
            x=np.concatenate(frames),
            y=np.concatenate(labels),
            source=np.concatenate(sources),
            meta=json.dumps(meta),
        )
    print("Prepared", output, digest(output), flush=True)


def load(path):
    with np.load(path, allow_pickle=False) as z:
        meta = json.loads(str(z["meta"]))
        x, y, s = z["x"], z["y"], z["source"]
    if (
        meta["format"] != "bx06-cic1"
        or meta["features"] != FEATURES
        or meta["labels"] != LABELS
        or [f["name"] for f in meta["files"]] != FILES
        or x.shape != (len(y), len(FEATURES))
        or y.ndim != 1
        or s.shape != y.shape
        or s.dtype.kind not in "iu"
        or y.dtype.kind not in "iu"
        or set(s) != set(range(len(FILES)))
        or set(y) != set(range(len(LABELS)))
        or not np.isfinite(x).all()
        or np.any(y[s == 0] != 0)
    ):
        raise ValueError("Incompatible dataset, labels or feature schema")
    return pd.DataFrame(x, columns=FEATURES), y, s, meta


def split(x, y, source):
    """Group known rows by shared float32 vectors. Monday and novel families never fit."""
    group = pd.util.hash_pandas_object(
        project(x, "shared21") + np.float32(0), index=False
    ).to_numpy()
    buckets = group % 100
    known = (source != 0) & (y < len(KNOWN_CLASSES))
    sets = {
        "fit": known & (buckets < 60),
        "cal": known & (buckets >= 60) & (buckets < 80),
        "known": known & (buckets >= 80),
    }
    used = group[sets["fit"] | sets["cal"]]
    fresh = ~np.isin(group, used)
    sets.update(monday=(source == 0) & fresh, unseen=(y >= len(KNOWN_CLASSES)) & fresh)
    for k, mask in sets.items():
        if not mask.any() or (
            k in ("fit", "cal", "known")
            and set(y[mask]) != set(range(len(KNOWN_CLASSES)))
        ):
            raise ValueError(f"Insufficient support in {k} split")
    indices = {k: np.flatnonzero(m) for k, m in sets.items()}
    report = {
        k: {
            "rows": len(ids),
            "unique_shared_inputs": len(np.unique(group[ids])),
            "by_class": {
                LABELS[i]: int((y[ids] == i).sum()) for i in np.unique(y[ids])
            },
        }
        for k, ids in indices.items()
    }
    report["removed_monday_matches"] = int(((source == 0) & ~fresh).sum())
    report["removed_unseen_matches"] = int(((y >= len(KNOWN_CLASSES)) & ~fresh).sum())
    return indices, report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--folder", type=Path, default=Path("CIC-IDS-2017"))
    p.add_argument("--output", type=Path, default=Path("research-runs/CIC2017-v06.npz"))
    p.add_argument("--cap", type=int, default=20000)
    args = p.parse_args()
    prepare(args.folder, args.output, args.cap)
