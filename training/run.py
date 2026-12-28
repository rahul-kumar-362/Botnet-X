"""Paired shadow research. Never updates models/active or contacts the live server."""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
import platform
import subprocess
import time

import numpy as np
import pandas as pd
import sklearn
import xgboost
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    confusion_matrix,
    precision_recall_fscore_support,
)
from threadpoolctl import threadpool_limits

from core import model
from core.compat import category
from core.schema import KNOWN_CLASSES
from training import dataset, portable


def hardware(device):
    if device == "cpu":
        return {"requested": device}
    try:
        gpu = (
            subprocess.check_output(
                ["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"],
                timeout=10,
                text=True,
            )
            .splitlines()[0]
            .strip()
        )
    except (OSError, subprocess.SubprocessError, IndexError) as exc:
        raise RuntimeError(
            "GPU unavailable. Select a T4 runtime or run the CPU workflow."
        ) from exc
    if not xgboost.build_info().get("USE_CUDA"):
        raise RuntimeError("Install the GPU-enabled xgboost wheel, not xgboost-cpu.")
    if device == "t4" and "T4" not in gpu.split():
        raise RuntimeError(
            f"Found {gpu}. Choose a T4 or explicitly select cuda for another GPU."
        )
    return {"requested": device, "gpu": gpu}


def score(bundle, X):
    rows = []
    for i in range(0, len(X), 4096):
        for g in model.gate(bundle, X.iloc[i : i + 4096]):
            rows.append((category(g), int(g["cls"]), int(np.argmax(g["proba"]))))
    return tuple(np.array(v) for v in zip(*rows))


def counts(cats):
    return {
        "rows": len(cats),
        **{
            k: int(np.sum(cats == k))
            for k in ("unfamiliar", "class", "benign", "ambiguous")
        },
    }


def evaluate(b, x, y, ids, families=dataset.LABELS):
    known = ids["known"]
    truth = y[known]
    cats, cls, raw = score(b, x.iloc[known])
    bot = KNOWN_CLASSES.index("Bot")
    pred_bot = (cats == "class") & (cls == bot)
    hits = int((pred_bot & (truth == bot)).sum())
    p, r, f, n = precision_recall_fscore_support(
        truth, raw, labels=np.arange(len(KNOWN_CLASSES)), zero_division=0
    )
    metrics = dict(
        accuracy=float(accuracy_score(truth, raw)),
        macro_f1=float(f1_score(truth, raw, average="macro")),
        confusion_matrix=confusion_matrix(truth, raw).tolist(),
        by_class={
            label: dict(
                precision=float(p[i]),
                recall=float(r[i]),
                f1=float(f[i]),
                rows=int(n[i]),
            )
            for i, label in enumerate(KNOWN_CLASSES)
        },
    )
    gate = dict(
        known=counts(cats),
        known_benign=counts(cats[truth == 0]),
        bot={
            **counts(cats[truth == bot]),
            "correct": hits,
            "predicted": int(pred_bot.sum()),
            "recall": hits / int(n[bot]),
            "precision": hits / int(pred_bot.sum()) if pred_bot.any() else None,
        },
    )
    gate["monday"] = counts(score(b, x.iloc[ids["monday"]])[0])
    novel = ids["unseen"]
    labels = y[novel]
    outputs = score(b, x.iloc[novel])[0]
    gate["unseen"] = counts(outputs)
    gate["unseen_by_family"] = {
        families[i]: counts(outputs[labels == i]) for i in np.unique(labels)
    }
    return {"classifier": metrics, "gate": gate}


def check_roundtrip(b, restored, X):
    for a, z in zip(score(b, X), score(restored, X), strict=True):
        np.testing.assert_array_equal(a, z)
    np.testing.assert_allclose(
        model.ood_scores(b, X)[0], model.ood_scores(restored, X)[0], rtol=0, atol=1e-10
    )
    np.testing.assert_allclose(
        b["clf"].predict_proba(X), restored["clf"].predict_proba(X), atol=1e-6
    )


def run(dataset_path, out, device):
    host = hardware(device)
    x, y, source, meta = dataset.load(dataset_path)
    ids, split = dataset.split(x, y, source)
    out.mkdir(parents=True, exist_ok=False)
    info = dict(
        version="0.6.0",
        created=datetime.now(timezone.utc).isoformat(),
        hardware=host,
        dataset_sha256=dataset.digest(dataset_path),
        dataset=meta,
        environment=dict(
            python=platform.python_version(),
            numpy=np.__version__,
            pandas=pd.__version__,
            sklearn=sklearn.__version__,
            xgboost=xgboost.__version__,
        ),
        split=split,
        profiles={},
        mode="offline only",
        scope="CIC-IDS-2017 sample. Known test shares source captures with training. Monday and seven unseen attack families excluded from fitting and calibration. No live accuracy claim.",
    )
    print({k: len(v) for k, v in ids.items()}, flush=True)
    with threadpool_limits(limits=2):
        for name in dataset.PROFILES:
            start = time.monotonic()
            print("Fitting", name, host, flush=True)
            frame = dataset.project(x, name)
            fit, cal = ids["fit"], ids["cal"]
            b = model.fit_partition(
                frame.iloc[fit],
                y[fit],
                frame.iloc[cal],
                y[cal],
                KNOWN_CLASSES,
                device="cpu" if device == "cpu" else "cuda",
            )
            secs = time.monotonic() - start
            print(
                "Fitted",
                b["trained_on"],
                "in",
                round(secs, 1),
                "s. Checking portable CPU predictor...",
                flush=True,
            )
            portable.save(b, out / name, name)
            restored = portable.load(out / name, name)
            check_roundtrip(b, restored, frame.iloc[ids["known"][:256]])
            result = evaluate(restored, frame, y, ids)
            result.update(
                train_device=b["trained_on"],
                fit_and_calibrate_seconds=round(secs, 2),
                features=b["features"],
                roundtrip_rows=256,
            )
            info["profiles"][name] = result
            print(
                name,
                "macro F1",
                result["classifier"]["macro_f1"],
                "gated Bot",
                result["gate"]["bot"],
                flush=True,
            )
    (out / "report.json").write_text(
        json.dumps(info, indent=2, allow_nan=False), encoding="utf-8"
    )
    print("Completed", out / "report.json", "(no activation)", flush=True)
    return info


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--device", choices=["cpu", "t4", "cuda"], default="cpu")
    p.add_argument(
        "--dataset", type=Path, default=Path("research-runs/CIC2017-v06.npz")
    )
    p.add_argument(
        "--out",
        type=Path,
        default=Path("research-runs") / datetime.now().strftime("run-%Y%m%d-%H%M%S-%f"),
    )
    args = p.parse_args()
    run(args.dataset, args.out, args.device)
