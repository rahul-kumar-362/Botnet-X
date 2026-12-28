"""Matched offline comparisons with Botnet-X v0.6 feature projections. No activation."""

import argparse
import platform
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
import xgboost
from .audit import save, sha
from core import model
from .generate import load_real
from .prepare import FEATURES, KEYS, KNOWN, LABELS, hashes, validate
from threadpoolctl import threadpool_limits
from training import dataset, portable
from training.run import check_roundtrip, counts, evaluate, hardware, score


def inputs(folder):
    x, y, p, t = load_real(folder)
    if FEATURES != dataset.PROFILES["windows23"] or KNOWN != dataset.KNOWN_CLASSES:
        raise ValueError("schema")
    if len(x) != len(np.unique(hashes(x))) or not validate(x, p).all():
        raise ValueError("Invalid real sample")
    if not np.array_equal(t == 4, y >= len(KNOWN)) or not np.all(y[t == 3] == 0):
        raise ValueError("Split mismatch")
    with np.load(folder / "synthetic.npz", allow_pickle=False) as z:
        s = pd.DataFrame(z["X"], columns=FEATURES)
        par = z["parent"]
        sy = z["y"]
        sp = z["protocol"]
        if not (
            z["features"].tolist() == FEATURES
            and z["classes"].tolist() == LABELS
            and z["is_synthetic"].all()
            and z["usage"].item() == "training_only"
        ):
            raise ValueError("Missing provenance")
        if not (
            len(par) == len(s) == len(set(par.tolist()))
            and np.all((par >= 0) & (par < len(x)))
            and np.all(t[par] == 0)
            and np.array_equal(y[par], sy)
            and np.array_equal(p[par], sp)
        ):
            raise ValueError("Training provenance failed")
        if (
            not validate(s, sp).all()
            or np.isin(hashes(s), hashes(x)).any()
            or len(s) != len(set(hashes(s)))
        ):
            raise ValueError("Invalid or overlapping synthetic features")
    ids = {k: np.flatnonzero(t == i) for i, k in enumerate(KEYS)}
    ids["fit"] = ids.pop("train")
    ids["cal"] = ids.pop("calibration")
    return (
        dataset.project(x, "windows23"),
        y,
        p,
        ids,
        dataset.project(s, "windows23"),
        sy,
    )


def run(folder, dest, device):
    h = hardware(device)
    x, y, p, ids, s, sy = inputs(folder)
    dest.mkdir(parents=True, exist_ok=False)
    meta = dict(
        hardware=h,
        versions=dict(
            python=platform.python_version(),
            xgboost=xgboost.__version__,
            sklearn=sklearn.__version__,
            numpy=np.__version__,
            pandas=pd.__version__,
        ),
        files={k: sha(folder / k) for k in ("real.npz", "synthetic.npz")},
        labels=LABELS,
        scope="Chronological within day and class. Same capture sources. Offline research only. No synthetic evaluation rows.",
        results={},
    )
    with threadpool_limits(limits=2):
        for name, aug in [("real_only", False), ("augmented", True)]:
            train = x.iloc[ids["fit"]]
            target = y[ids["fit"]]
            if aug:
                train = pd.concat([train, s], ignore_index=True)
                target = np.r_[target, sy]
            print("Training", name, len(train), flush=True)
            b = model.fit_partition(
                train,
                target,
                x.iloc[ids["cal"]],
                y[ids["cal"]],
                KNOWN,
                device="cuda" if device != "cpu" else "cpu",
            )
            portable.save(b, dest / name, "windows23")
            check_roundtrip(
                b, portable.load(dest / name, "windows23"), x.iloc[ids["known"][:256]]
            )
            print("Evaluating", name, flush=True)
            metrics = evaluate(b, x, y, ids, families=LABELS)
            metrics.update(
                rows=len(train),
                device=b["trained_on"],
                roundtrip_predictions_checked=256,
            )
            test = ids["known"]
            m = test[(p[test] == 17) & (y[test] == 0)]
            metrics["benign_udp_known"] = counts(score(b, x.iloc[m])[0])
            meta["results"][name] = metrics
            save(dest / "comparison.json", meta)
            print(
                name,
                metrics["classifier"]["macro_f1"],
                metrics["gate"]["bot"],
                metrics["gate"]["known_benign"],
                flush=True,
            )


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--data", type=Path, default=Path(__file__).resolve().parent)
    a.add_argument("--out", type=Path, required=True)
    a.add_argument("--device", choices=["cpu", "t4", "cuda"], default="cpu")
    v = a.parse_args()
    run(v.data, v.out, v.device)
    from .benchmark import finish

    finish(v.data, v.out)
