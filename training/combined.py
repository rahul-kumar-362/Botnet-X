"""Reproduce the three offline models on one common flow schema and test set."""

import argparse
import hashlib
import json
import platform
import time
from pathlib import Path

import numpy as np
import pandas as pd
import scipy
import sklearn
import xgboost
from sklearn.metrics import f1_score
from threadpoolctl import threadpool_limits

from core import model
from lab07.audit import save, sha
from lab07.generate import SEED
from training import paired, portable
from training import pool_data as data
from training.run import check_roundtrip, score

ARMS = ("cic", "pooled", "augmented")
K = len(data.KNOWN)
UNKNOWN = -1
AMBIGUOUS = -2


def ratio(a, b):
    return int(a) / int(b) if b else None


def array_hash(a):
    return hashlib.sha256(np.asarray(a).tobytes()).hexdigest()


def classes(y, d):
    """Per-class one-vs-rest errors. A rejected known row is a false negative."""
    out = {}
    for k, name in enumerate(data.KNOWN):
        actual = y == k
        guess = d == k
        tp = int((actual & guess).sum())
        fp = int((~actual & guess).sum())
        n = int(actual.sum())
        out[name] = {
            "rows": n,
            "tp": tp,
            "fp": fp,
            "precision": ratio(tp, tp + fp),
            "recall": ratio(tp, n),
        }
    return out


def stats(y, d):
    known = y < K
    actual_unknown = ~known
    benign = y == 0
    attack = (y > 0) & known
    flagged = d > 0
    out = {
        "rows": len(y),
        "known_rows": int(known.sum()),
        "known_gated_macro_f1": float(
            f1_score(
                y[known],
                d[known],
                labels=np.arange(K),
                average="macro",
                zero_division=0,
            )
        ),
        "by_class": classes(y[known], d[known]),
        "benign_attack_fp": int((benign & flagged).sum()),
        "benign_fpr": ratio((benign & flagged).sum(), benign.sum()),
        "benign_review": int((benign & (d < 0)).sum()),
        "known_attack_called_benign": int((attack & (d == 0)).sum()),
        "unfamiliar_on_known": int((known & (d == UNKNOWN)).sum()),
        "ambiguous_on_known": int((known & (d == AMBIGUOUS)).sum()),
        "unknown_recall": ratio(
            (actual_unknown & (d == UNKNOWN)).sum(), actual_unknown.sum()
        ),
        "decision_sha256": array_hash(d.astype("i1")),
    }
    if actual_unknown.any():
        out["unknown"] = {}
        for k in np.unique(y[actual_unknown]):
            sub = d[y == k]
            r = int((sub == UNKNOWN).sum())
            out["unknown"][data.LABELS[k]] = {
                "rows": len(sub),
                "unfamiliar": r,
                "recall": ratio(r, len(sub)),
                "benign": int((sub == 0).sum()),
                "attack": int((sub > 0).sum()),
                "ambiguous": int((sub == AMBIGUOUS).sum()),
            }
        out["unknown_macro_recall"] = float(
            np.mean([v["recall"] for v in out["unknown"].values()])
        )
        out["all_label_fp"] = {name: val["fp"] for name, val in classes(y, d).items()}
    return out


def decision(bundle, x):
    cat, cls, _ = score(bundle, x)
    if not np.isin(cat, ["benign", "class", "unfamiliar", "ambiguous"]).all():
        raise ValueError("Unexpected decision")
    return np.where(
        cat == "class",
        cls,
        np.where(cat == "benign", 0, np.where(cat == "ambiguous", AMBIGUOUS, UNKNOWN)),
    ).astype("int8")


def train(arm, real, syn, out):
    allowed = real if arm != "cic" else real[real.source == data.BASE]
    fit = allowed[allowed.part == 0]
    cal = allowed[allowed.part == 1]
    fields = data.FIELDS
    x = fit[fields]
    y = fit.y.to_numpy()
    if arm == "augmented":
        data.verify_parents(real, syn)
        x = pd.concat([x, syn[fields]], ignore_index=True)
        y = np.r_[y, syn.y.to_numpy()]
    if set(y) != set(range(K)) or set(cal.y) != set(range(K)):
        raise ValueError("Missing known class or leaked label")
    print("Training", arm, len(x), "calibration", len(cal), flush=True)
    b = model.fit_partition(
        x.astype("float64"),
        y,
        cal[fields].astype("float64"),
        cal.y.to_numpy(),
        data.KNOWN,
        **paired.PARAMS,
    )
    portable.save(b, out / arm, "flows4")
    restored = portable.load(out / arm, "flows4")
    check_roundtrip(
        b, restored, real.loc[real.part == 2, fields].iloc[:256].astype("float64")
    )
    return restored


def choice(dev):
    # Predeclared ranking. Prefer the lower benign alarm rate, then the simpler arm on ties.
    return max(
        ARMS, key=lambda a: (dev[a]["known_gated_macro_f1"], -dev[a]["benign_fpr"])
    )


def identity(rows):
    return array_hash(
        np.column_stack(
            [
                rows.index.to_numpy(dtype="<u8"),
                rows.key.to_numpy(dtype="<u8"),
                rows.y.to_numpy(dtype="<u8"),
            ]
        ).astype("<u8")
    )


def compare(real, syn, out):
    dev = real[real.part == 2]
    test = real[real.part == 3]
    models = {}
    dev_scores = {}
    for a in ARMS:
        models[a] = train(a, real, syn, out)
        d = decision(models[a], dev[data.FIELDS].astype("float64"))
        dev_scores[a] = stats(dev.y.to_numpy(), d)
    selected = choice(dev_scores)
    record = {"selected": selected, "development": dev_scores, "dev_id": identity(dev)}
    save(out / "selection.json", record)
    print("Frozen development choice", selected, flush=True)
    result = {**record, "test_id": identity(test), "test": {}, "sources": {}}
    x = test[data.FIELDS].astype("float64")
    y = test.y.to_numpy()
    decisions = {}
    for a in ARMS:
        d = decision(models[a], x)
        decisions[a] = d
        m = stats(y, d)
        result["test"][a] = m
        result["sources"][a] = {}
        for source in data.SOURCES:
            mask = test.source.to_numpy() == source
            result["sources"][a][source] = stats(y[mask], d[mask])
        print(
            a,
            len(d),
            "gated macro F1",
            m["known_gated_macro_f1"],
            "benign FP",
            m["benign_attack_fp"],
            "unknown recall",
            m["unknown_recall"],
            flush=True,
        )
    np.savez_compressed(
        out / "decisions.npz", row=test.index.to_numpy(), truth=y, **decisions
    )
    return result


def verify(result, reference):
    if result != reference:
        raise ValueError(
            "Counts, row identities, decisions or metrics differ from reference"
        )
    print("MATCH: data inventory, common splits, choice, decisions and metrics")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--archive", type=Path, help="Pinned revised CIC ZIP")
    g.add_argument(
        "--prepared", type=Path, help="Previously verified Phase 1 data directory"
    )
    ap.add_argument(
        "--sources", type=Path, help="Directory with the 37 lab07 flow summary files"
    )
    ap.add_argument("--out", type=Path, default=Path("research-runs/combined"))
    ap.add_argument("--compare", type=Path)
    args = ap.parse_args()
    out = args.out
    if out.exists():
        ap.error("Choose a fresh --out directory")
    if args.compare:
        reference = json.loads(args.compare.read_text(encoding="utf8"))
    out.mkdir(exist_ok=False, parents=True)
    t = time.monotonic()
    prepared, sources = data.acquire(out, args.prepared, args.archive, args.sources)
    root = data.ROOT
    cfg = {
        "features": data.FIELDS,
        "known": data.KNOWN,
        "withheld": data.prepare.NEW,
        "reserved": data.RESERVED,
        "model": paired.PARAMS,
        "sampling_seed": 701,
        "synthetic_seed": SEED,
        "split": "CIC paired chronology, external common key mod 100 at 65/80/90, test wins overlaps",
        "ranking": "Highest pooled development known gated macro F1, then lower benign FPR, then arm order",
        "order": list(ARMS),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "versions": {
            m.__name__: m.__version__ for m in (np, pd, scipy, sklearn, xgboost)
        },
        "archive": json.loads((root / "lab07/archive.json").read_text()),
        "hashes": {
            **{e["name"]: e["sha256"] for e in data.manifest()},
            **{n: sha(prepared / n) for n in data.CACHE_HASH},
        },
        "code": {
            n: sha(root / n)
            for n in (
                "training/pool_data.py",
                "training/combined.py",
                "training/paired.py",
                "training/portable.py",
                "training/run.py",
                "core/model.py",
                "core/compat.py",
                "lab07/prepare.py",
                "lab07/generate.py",
                "lab07/fit.py",
                "lab07/external.py",
                "lab08/transfer.py",
            )
        },
    }
    save(out / "config.json", cfg)
    real, syn, inventory = data.build(prepared, sources, out)
    save(out / "inventory.json", inventory)
    print("Retained", len(real), "real and", len(syn), "fit-only variants", flush=True)
    with threadpool_limits(limits=2):
        results = compare(real, syn, out)
    with np.load(out / "partitions.npz", allow_pickle=False) as p:
        hashes = {
            k: array_hash(p[k].astype(p[k].dtype.newbyteorder("<"))) for k in p.files
        }
    evidence = {"inventory": inventory, "partition_hashes": hashes, **results}
    save(out / "evidence.json", evidence)
    save(
        out / "sha256.json",
        {
            p.relative_to(out).as_posix(): sha(p)
            for p in sorted(out.rglob("*"))
            if p.is_file()
        },
    )
    print("Elapsed seconds", round(time.monotonic() - t, 2), flush=True)
    if args.compare:
        verify(evidence, reference)


if __name__ == "__main__":
    main()
