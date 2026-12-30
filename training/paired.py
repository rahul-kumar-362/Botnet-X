"""Fit the core and lab07 candidates on the same revised CIC records, offline."""

import time

import numpy as np
import pandas as pd
from sklearn.ensemble import ExtraTreesClassifier
from threadpoolctl import threadpool_limits

from core import model
from lab07 import benchmark, fit, prepare
from lab07.audit import save
from training import dataset, portable
from training.run import check_roundtrip

PROFILES = {"core34": "reference34", "real23": "windows23", "augmented23": "windows23"}
PARAMS = {"device": "cpu", "alpha": 0.03, "ood_alpha": 0.01, "seed": 42}
FOREST = {
    "n_estimators": 40,
    "max_depth": 20,
    "min_samples_leaf": 2,
    "random_state": 707,
    "n_jobs": 2,
}
# Fixed before scoring. Within 0.5 percentage points, prefer fewer fitted components,
# real parents only, then fewer required collector measurements.
ORDER = ("real23", "core34", "augmented23", "guard23")
MARGIN = 0.005


def split_known(y, day, times, ids):
    """Reserve later timestamps within each known day and class for evaluation."""
    known = ids["known"]
    development = np.zeros(len(y), dtype=bool)
    for d, k in np.unique(np.column_stack((day[known], y[known])), axis=0):
        group = known[(day[known] == d) & (y[known] == k)]
        t = times[group]
        cut = np.quantile(t, 0.5, method="lower")
        development[group[t <= cut]] = True
    parts = {k: v for k, v in ids.items() if k != "known"}
    parts["dev"] = known[development[known]]
    parts["known"] = known[~development[known]]
    for part in ("fit", "cal", "dev", "known"):
        if set(y[parts[part]]) != set(range(len(prepare.KNOWN))):
            raise ValueError(f"Missing known class in {part}")
    flat = np.concatenate(list(parts.values()))
    if not np.array_equal(np.sort(flat), np.arange(len(y))):
        raise ValueError("Partitions must cover each row exactly once")
    return parts


def inputs(folder, out):
    # Reuse the release checks on labels, protocol, parentage and projected overlap.
    x, y, p, ids, s, sy = fit.inputs(folder)
    with np.load(folder / "columns34.npz", allow_pickle=False) as a:
        day, row, times, h = (a[k] for k in ("day", "row", "time", "group"))
        extra = pd.DataFrame(a["extra"], columns=a["columns"].tolist())
    if (
        list(extra) != list(prepare.EXTRA.values())
        or len(extra) != len(x)
        or not np.isfinite(extra).all().all()
    ):
        raise ValueError("Invalid core extension")
    if not np.array_equal(prepare.hashes(x), h):
        raise ValueError("Core and lab07 rows are misaligned")
    if len(np.unique((day.astype("int64") << 32) + row)) != len(x):
        raise ValueError("Duplicate source row")
    with np.load(folder / "real.npz", allow_pickle=False) as data:
        np.testing.assert_array_equal(day, data["day"])
    ids = split_known(y, day, times, ids)
    if np.any(day[ids["monday"]] != 0) or (day == 0).sum() != len(ids["monday"]):
        raise ValueError("Monday isolation failed")
    part = np.empty(len(y), dtype="uint8")
    for i, k in enumerate(ids):
        part[ids[k]] = i
    np.savez_compressed(
        out / "split.npz",
        day=day,
        row=row,
        group=h,
        labels=y,
        part=part,
        names=list(ids),
    )
    # Both candidates use the same projected values for their shared measurements.
    both = pd.concat([x, extra], axis=1)[dataset.PROFILES["reference34"]]
    return both, y, p, ids, s, sy


def train(out):
    start = time.monotonic()
    print("Checking row identities and fit-only synthetic parentage", flush=True)
    both, y, p, ids, s, sy = inputs(out / "data", out)
    sizes = {
        k: {prepare.LABELS[i]: int((y[v] == i).sum()) for i in np.unique(y[v])}
        for k, v in ids.items()
    }
    save(out / "partitions.json", sizes)
    print({k: len(v) for k, v in ids.items()}, flush=True)
    fit_id, cal = ids["fit"], ids["cal"]
    times = {"verify": time.monotonic() - start}
    with threadpool_limits(limits=2):
        for key, profile in PROFILES.items():
            begin = time.monotonic()
            cols = dataset.PROFILES[profile]
            frame = both[cols]
            x_tr, y_tr = frame.iloc[fit_id], y[fit_id]
            if key == "augmented23":
                x_tr = pd.concat([x_tr, s], ignore_index=True)
                y_tr = np.r_[y_tr, sy]
            print("Training", key, len(y_tr), flush=True)
            b = model.fit_partition(
                x_tr, y_tr, frame.iloc[cal], y[cal], prepare.KNOWN, **PARAMS
            )
            portable.save(b, out / key, profile)
            check_roundtrip(
                b, portable.load(out / key, profile), frame.iloc[ids["dev"][:256]]
            )
            times[key] = time.monotonic() - begin
            print("Fitted and checked", key, round(times[key], 1), "s", flush=True)
            del b, x_tr, y_tr, frame
        begin = time.monotonic()
        print("Training guard support", flush=True)
        frame = both[prepare.FEATURES]
        forest = ExtraTreesClassifier(**FOREST).fit(frame.iloc[fit_id], y[fit_id])
        benign = cal[y[cal] == 0]
        confidence = forest.predict_proba(frame.iloc[benign])[:, 0]
        limits = np.array(
            [np.quantile(confidence[p[benign] == proto], 0.01) for proto in (6, 17)]
        )
        benchmark.export(forest, out / "support.npz", limits)
        np.testing.assert_allclose(
            benchmark.confidence(out / "support.npz", frame.iloc[benign])[0],
            confidence,
            atol=1e-10,
        )
        times["guard23"] = time.monotonic() - begin
    save(out / "fit-seconds.json", times)
    return both, y, p, ids
