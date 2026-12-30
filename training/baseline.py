"""Rebuild the paired CIC baseline in a new folder. No activation or capture."""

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
from sklearn.metrics import accuracy_score, f1_score
from threadpoolctl import threadpool_limits

from lab07 import benchmark, generate, prepare, restore_sources
from lab07.audit import save, sha
from training import paired, portable
from training.run import counts, score

ROOT = Path(__file__).resolve().parents[1]
CLASSES = np.arange(len(prepare.KNOWN))


def choose(dev):
    """Prefer the simpler candidate within the predeclared margin of the best."""
    scores = {name: dev[name]["gated_macro_f1"] for name in paired.ORDER}
    if not np.isfinite(list(scores.values())).all():
        raise ValueError("Non-finite development score")
    cutoff = max(scores.values()) - paired.MARGIN
    return next(name for name in paired.ORDER if scores[name] >= cutoff)


def measure(y, cats, cls, raw, part):
    # A withheld prediction cannot earn credit for its unreported top class.
    decision = np.where(
        cats == "class",
        cls,
        np.where(cats == "benign", 0, np.where(cats == "ambiguous", -2, -1)),
    )
    result = counts(cats)
    result["decision_sha256"] = hashlib.sha256(
        decision.astype("i1").tobytes()
    ).hexdigest()
    if part == "unseen":
        result["families"] = {
            prepare.LABELS[i]: counts(cats[y == i]) for i in np.unique(y)
        }
    if part in ("dev", "known"):
        actual = y == prepare.KNOWN.index("Bot")
        predicted = decision == prepare.KNOWN.index("Bot")
        tp = int((actual & predicted).sum())
        result.update(
            raw_accuracy=float(accuracy_score(y, raw)),
            raw_macro_f1=float(
                f1_score(y, raw, labels=CLASSES, average="macro", zero_division=0)
            ),
            gated_macro_f1=float(
                f1_score(y, decision, labels=CLASSES, average="macro", zero_division=0)
            ),
            benign_inputs=counts(cats[y == 0]),
            bot={
                "rows": int(actual.sum()),
                "correct": tp,
                "predicted": int(predicted.sum()),
                "precision": tp / int(predicted.sum()) if predicted.any() else None,
                "recall": tp / int(actual.sum()) if actual.any() else None,
            },
        )
    return result


def evaluate(out, both, y, protocol, ids):
    report = {}
    with threadpool_limits(limits=2):
        bundles = {
            key: portable.load(out / key, profile)
            for key, profile in paired.PROFILES.items()
        }
        for part in ("dev", "known", "monday", "unseen"):
            rows = ids[part]
            print("Scoring", part, len(rows), flush=True)
            x = both.iloc[rows]
            pred = {k: score(b, x[b["features"]]) for k, b in bundles.items()}
            z = x[prepare.FEATURES]
            conf, limits = benchmark.confidence(out / "support.npz", z)
            real, cls, raw = pred["real23"]
            guarded, _ = benchmark.guard(
                z,
                protocol[rows],
                np.full(len(z), "unknown"),
                real,
                pred["augmented23"][0],
                conf,
                limits,
            )
            pred["guard23"] = (guarded, cls, raw)
            report[part] = {k: measure(y[rows], *v, part) for k, v in pred.items()}
            if part == "dev":
                report["selected"] = choose(report[part])
                save(
                    out / "selection.json",
                    {"selected": report["selected"], "development": report[part]},
                )
                print("Development choice", report["selected"], flush=True)
    save(out / "metrics.json", report)
    return report


def configuration():
    return {
        "archive": json.loads(
            (ROOT / "lab07/archive.json").read_text(encoding="utf-8")
        ),
        "sampling_seed": 701,
        "augmentation_seed": generate.SEED,
        "model": paired.PARAMS,
        "forest": paired.FOREST,
        "profiles": paired.PROFILES,
        "selection": {
            "metric": "dev.gated_macro_f1",
            "margin": paired.MARGIN,
            "order": list(paired.ORDER),
        },
        "split": "lab07 with lower median timestamp per known day and class allocated to development",
        "versions": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "scipy": scipy.__version__,
            "pandas": pd.__version__,
            "sklearn": sklearn.__version__,
            "xgboost": xgboost.__version__,
        },
        "code_sha256": {
            path: hashlib.sha256(
                (ROOT / path).read_bytes().replace(b"\r\n", b"\n")
            ).hexdigest()
            for path in (
                "lab07/prepare.py",
                "lab07/generate.py",
                "lab07/fit.py",
                "lab07/benchmark.py",
                "core/schema.py",
                "core/compat.py",
                "core/model.py",
                "training/dataset.py",
                "training/portable.py",
                "training/run.py",
                "training/paired.py",
                "training/baseline.py",
            )
        },
    }


def evidence(out, report):
    # Hash numeric split contents independently of ZIP compression and timestamps.
    digest = hashlib.sha256()
    with np.load(out / "split.npz", allow_pickle=False) as split:
        for name in sorted(split.files):
            a = split[name]
            digest.update(name.encode())
            digest.update(a.astype(a.dtype.newbyteorder("<")).tobytes())
    return {"split_sha256": digest.hexdigest(), "metrics": report}


def verify(actual, reference):
    if actual["split_sha256"] != reference["split_sha256"]:
        raise ValueError("Split identity mismatch")
    if actual["metrics"] != reference["metrics"]:
        raise ValueError("Metrics or per-row decisions differ. Inspect metrics.json")
    print("MATCH: split, model choice, decision hashes and all reported metrics")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--archive",
        type=Path,
        help="Verified local revised CIC ZIP. Default downloads the pinned public archive.",
    )
    parser.add_argument("--out", type=Path, default=Path("research-runs/phase1"))
    parser.add_argument(
        "--compare", type=Path, help="Verify against a prior evidence.json"
    )
    args = parser.parse_args()
    out = args.out
    if out.exists():
        parser.error("Output exists. Choose a fresh --out directory.")
    config = configuration()
    archive = args.archive
    if archive is None:
        cache = Path("research-runs/sources")
        cache.mkdir(parents=True, exist_ok=True)
        spec = config["archive"]
        restore_sources.get(
            {
                "url": spec["source"],
                "name": "improved.zip",
                "bytes": 343549013,
                "sha256": spec["sha256"],
            },
            cache,
        )
        archive = cache / "improved.zip"
    if sha(archive) != config["archive"]["sha256"]:
        parser.error("Source archive checksum mismatch")
    out.mkdir(parents=True, exist_ok=False)
    save(out / "config.json", config)
    start = time.monotonic()
    prepare.build(archive, out / "data", paired=True)
    generate.generate(out / "data", out / "data")
    prepared = time.monotonic()
    data = paired.train(out)
    fitted = time.monotonic()
    report = evaluate(out, *data)
    finished = time.monotonic()
    save(
        out / "runtime.json",
        {
            "platform": platform.platform(),
            "prepare_seconds": prepared - start,
            "fit_and_check_seconds": fitted - prepared,
            "score_seconds": finished - fitted,
        },
    )
    result = evidence(out, report)
    save(out / "evidence.json", result)
    save(
        out / "sha256.json",
        {
            p.relative_to(out).as_posix(): sha(p)
            for p in sorted(out.rglob("*"))
            if p.is_file()
        },
    )
    print("Offline results", out / "metrics.json", flush=True)
    if args.compare:
        verify(result, json.loads(args.compare.read_text(encoding="utf-8")))


if __name__ == "__main__":
    main()
