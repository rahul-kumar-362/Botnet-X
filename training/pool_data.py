"""Common, observed flow fields only. No packet capture, addresses or final source."""

import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

from lab07 import external, generate, prepare, restore_sources
from lab07.audit import sha
from lab08.transfer import BASE, normalize
from training import paired

ROOT = Path(__file__).resolve().parents[1]
FIELDS = external.COLS
KNOWN = prepare.KNOWN
LABELS = prepare.LABELS
SOURCES = (BASE, "CTU-13", "IoT-23", "ToN-IoT")
PARTS = ("fit", "cal", "dev", "test")
RESERVED = "BoT-IoT"
CACHE_HASH = {
    "real.npz": "01ca805e1dd4109b8e85e1bc6e10b619f727bb29b4e48f128c2b661ae69a7b5b",
    "synthetic.npz": "83a975232b9d7fb040bf615be10ba0cc320a94123f7876397eb82429d96ccea5",
    "columns34.npz": "2f09f619e3285caf8409632195e60dbe86114df38b7cc1fc4def27c354432e66",
}


def manifest():
    files = json.loads((ROOT / "lab07/flow_sources.json").read_text())
    items = [m for m in files if m["name"] != "cic23.csv"]
    if len(items) != 37 or any(
        not m["name"].startswith(("home-", "iot-", "ctu-", "ton.csv")) for m in items
    ):
        raise ValueError("Unexpected external source list")
    return items


def acquire(out, prepared=None, archive=None, sources=None):
    """Local paths must be complete. Without them use the repo's pinned HTTPS downloader."""
    cache = out.parent / "pool-sources"
    cache.mkdir(exist_ok=True)
    spec = json.loads((ROOT / "lab07/archive.json").read_text())
    requested = manifest()
    local = []
    if prepared:
        local.extend((prepared / k, h) for k, h in CACHE_HASH.items())
    elif archive:
        local.append((archive, spec["sha256"]))
    if sources:
        local.extend((sources / e["name"], e["sha256"]) for e in requested)
    missing = [str(p) for p, _ in local if not p.is_file()]
    if missing:
        raise FileNotFoundError("Missing inputs: " + ", ".join(missing))
    for p, h in local:
        if sha(p) != h:
            raise ValueError(f"Checksum mismatch: {p}")

    def fetch(e):
        print("Verifying", e["name"], flush=True)
        try:
            restore_sources.get(e, cache)
        except (OSError, ValueError) as err:
            raise RuntimeError(f"Cannot obtain {e['name']} from {e['url']}") from err

    if not sources:
        for e in requested:
            fetch(e)
        sources = cache
    if not prepared:
        if not archive:
            fetch(
                {
                    "name": "improved.zip",
                    "url": spec["source"],
                    "sha256": spec["sha256"],
                    "bytes": 343549013,
                }
            )
            archive = cache / "improved.zip"
        prepared = out / "data"
        prepare.build(archive, prepared, paired=True)
        generate.generate(prepared, prepared)
    return prepared, sources


def zeek_rows(path):
    columns = [
        "ts",
        "uid",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "service",
        "duration",
        "orig_bytes",
        "resp_bytes",
        "conn_state",
        "local_orig",
        "local_resp",
        "missed_bytes",
        "history",
        "orig_pkts",
        "orig_ip_bytes",
        "resp_pkts",
        "resp_ip_bytes",
        "tunnel_parents",
        "label",
    ]
    with path.open(encoding="utf8") as src:
        valid = False
        for line in src:
            if line.startswith("#fields"):
                hdr = line.split()[1:]
                valid = hdr[:-1] == columns and hdr[-1] in (
                    "detailed-label",
                    "det_label",
                )
                if not valid:
                    raise ValueError(f"Bad fields in {path.name}")
            if not line.strip() or line.startswith("#"):
                continue
            r = line.split()
            if not valid or len(r) != 23:
                raise ValueError(f"Malformed row in {path.name}")
            label = r[-1] if r[-2].lower() == "malicious" else r[-2].lower()
            tag = {"benign": "BENIGN", "DDoS": "DDoS"}.get(label)
            # A dash indicates absent timing, even when just one packet was seen.
            if r[14] != "0" or r[8] == "-" or "-" in (r[16], r[18]):
                tag = None
            count = None if "-" in (r[16], r[18]) else int(r[16]) + int(r[18])
            yield r[6], r[5], r[8], count, label, tag


def read_external(path):
    if path.name.startswith("ctu-"):
        source = "CTU-13"
        data = external.load(path)
        meta = pd.read_csv(path, usecols=["Label", "Dir"])
        native = meta.Label.str.extract(
            r"^flow=(From-Normal|From-Botnet|To-Normal|To-Botnet|From-Background|To-Background|Normal|Background)(?:-|$)",
            expand=False,
        ).fillna("other")
        target = native.map({"From-Normal": "BENIGN", "From-Botnet": "Bot"})
        target = target.where(
            meta.Dir.str.strip().isin(["->", "<->"]) & data.target.notna()
        )
    elif path.name == "ton.csv":
        source = "ToN-IoT"
        data = external.load(path)
        meta = pd.read_csv(path, usecols=["type", "missed_bytes"])
        native = meta.type
        target = native.map({"normal": "BENIGN", "ddos": "DDoS"}).where(
            meta.missed_bytes == 0
        )
    else:
        source = "IoT-23"
        data = pd.DataFrame(zeek_rows(path), columns=FIELDS + ["native", "tag"])
        native = data.pop("native")
        target = data.pop("tag")
    raw = Counter(native.tolist())
    data["target"] = target.map({"BENIGN": 0, "Bot": 1, "DDoS": 1})
    clean = normalize(data)
    x = clean[FIELDS].copy()
    x["y"] = target.loc[x.index].map(KNOWN.index).astype("int16")
    x["source"] = source
    return source, raw, x.reset_index(drop=True)


def projection(x, protocol):
    return pd.DataFrame(
        {
            "protocol": protocol,
            "port": x.dst_port,
            "seconds": x.duration,
            "packets": x.fwd_pkts + x.bwd_pkts,
        }
    )


def ids(df):
    return external.key(df)


def class_counts(frame):
    return {
        s: {
            LABELS[int(c)]: int(n)
            for c, n in frame.loc[frame.source == s, "y"]
            .value_counts()
            .sort_index()
            .items()
        }
        for s in SOURCES
    }


def assign(frame):
    """Keep CIC partitions. Group external rows by the four actual model inputs."""
    x = frame.copy()
    x[FIELDS] = x[FIELDS].astype("float32")
    x["key"] = ids(x)
    ext = x.source != BASE
    folds = x.loc[ext, "key"].to_numpy() % 100
    x.loc[ext, "part"] = np.searchsorted([65, 80, 90], folds, side="right")
    if not x.part.isin(range(4)).all():
        raise ValueError("Invalid split")
    if ((x.y >= len(KNOWN)) & (x.part != 3)).any():
        raise ValueError("Held family leaked")
    x["part"] = x.part.astype("uint8")
    # Keep evaluation intact. Remove any identical, less protected inputs.
    keep = x.groupby("key", sort=False).part.transform("max") == x.part
    removed = class_counts(x.loc[~keep])
    clean = x.loc[keep].copy()
    if clean.groupby("key").part.nunique().max() != 1:
        raise ValueError("Cross-partition overlap")
    return clean, removed


def augment(real, synthetic, sy, prepared):
    """Only retained fit rows can be parents. One time-scaled variant per chosen parent."""
    fit = real[real.part == 0]
    with np.load(prepared / "synthetic.npz", allow_pickle=False) as z:
        parents = z["parent"]
        sx = projection(synthetic, z["protocol"])
    sx["parent"] = parents
    sx["y"] = sy
    sx["source"] = BASE
    sx = sx.loc[sx.parent.isin(fit.index)].copy()
    ext = fit.loc[(fit.source != BASE) & (fit.seconds > 0.001) & (fit.packets > 1)]
    rng = np.random.default_rng(generate.SEED)
    ext = ext.iloc[rng.permutation(len(ext))[: len(ext) // 2]].copy()
    ext["parent"] = ext.index
    ext["seconds"] = ext.seconds.astype("float64") * np.exp(
        rng.uniform(np.log(0.8), np.log(1.25), len(ext))
    )
    ext = ext.loc[ext.seconds.between(0.001, 120)]
    both = pd.concat([sx, ext[sx.columns]], ignore_index=True)
    both[FIELDS] = both[FIELDS].astype("float32")
    both["key"] = ids(both)
    both = both.loc[~both.key.isin(real.key)].drop_duplicates("key").copy()
    verify_parents(real, both)
    return both


def verify_parents(real, syn):
    if not syn.parent.is_unique or not syn.parent.isin(real.index).all():
        raise ValueError("Invalid synthetic parent")
    p = real.loc[syn.parent]
    if not np.array_equal(ids(syn), syn.key.to_numpy()):
        raise ValueError("Synthetic input identity mismatch")
    if not p.part.eq(0).all() or syn.key.isin(real.key).any() or not syn.key.is_unique:
        raise ValueError("Synthetic overlap or non-training parent")
    for k in ("y", "source", "protocol", "port", "packets"):
        if not np.array_equal(p[k].to_numpy(), syn[k].to_numpy()):
            raise ValueError("Synthetic provenance mismatch")


def build(prepared, sources, out):
    both, y, protocol, split, syn, sy = paired.inputs(prepared, out)
    cic = projection(both, protocol)
    del both
    cic["source"] = BASE
    cic["y"] = y
    cic["part"] = -1
    for i, k in enumerate(("fit", "cal", "dev", "known", "monday", "unseen")):
        cic.loc[split[k], "part"] = min(i, 3)
    raw = {BASE: {LABELS[int(k)]: int(n) for k, n in cic.y.value_counts().items()}}
    # Keep the original CIC row index until parents have been matched.
    frames = [cic]
    for e in manifest():
        source, counts, sub = read_external(sources / e["name"])
        raw.setdefault(source, Counter()).update(counts)
        frames.append(sub)
    full = pd.concat(frames, ignore_index=True)
    if not np.isfinite(full[FIELDS]).all().all():
        raise ValueError("Missing measurement")
    data, removed = assign(full)
    synthetic = augment(data, syn, sy, prepared)
    stages = {k: class_counts(data[data.part == i]) for i, k in enumerate(PARTS)}
    stages["synthetic"] = class_counts(synthetic)
    stages["removed_overlap"] = removed
    np.savez_compressed(
        out / "partitions.npz",
        row=data.index.to_numpy(dtype="int64"),
        source=pd.Categorical(data.source, categories=SOURCES).codes,
        key=data.key.to_numpy(),
        y=data.y.to_numpy(),
        part=data.part.to_numpy(),
        parent=synthetic.parent.to_numpy(),
        variant=synthetic.key.to_numpy(),
    )
    return (
        data,
        synthetic,
        {"raw": raw, "matched": class_counts(full), "stages": stages},
    )
