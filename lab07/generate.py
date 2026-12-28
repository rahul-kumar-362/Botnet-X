"""Generate time-scaled aggregate features exclusively from the improved training partition."""

import argparse
from pathlib import Path

import numpy as np
import pandas as pd
from .audit import save
from .prepare import FEATURES, KEYS, LABELS, hashes, validate

SEED = 707


def load_real(folder):
    with np.load(folder / "real.npz", allow_pickle=False) as z:
        if (
            z["features"].tolist() != FEATURES
            or z["classes"].tolist() != LABELS
            or z["partitions"].tolist() != KEYS
        ):
            raise ValueError("Unexpected schema")
        return pd.DataFrame(z["X"], columns=FEATURES), z["y"], z["protocol"], z["part"]


def generate(folder, out):
    out.mkdir(exist_ok=True, parents=True)
    x, y, p, part = load_real(folder)
    rng = np.random.default_rng(SEED)
    eligible = np.flatnonzero(
        (part == 0) & (x.iat_mean > 0) & (x.fwd_pkts + x.bwd_pkts > 1)
    )
    idx = rng.permutation(eligible)
    d = x.iloc[idx].reset_index(drop=True).copy()
    # Apply one factor to all gaps. Relative timing, direction, counts and bytes stay linked.
    scale = np.exp(rng.uniform(np.log(0.80), np.log(1.25), len(d)))
    for col in ["iat_mean", "iat_max", "iat_min", "fwd_iat_mean", "bwd_iat_mean"]:
        d[col] *= scale
    n = d.fwd_pkts + d.bwd_pkts
    d.duration = np.maximum(0.001, d.iat_mean * (n - 1))
    d.pkt_rate = n / d.duration
    d.byte_rate = (d.fwd_bytes + d.bwd_bytes) / d.duration
    h = hashes(d)
    valid = (
        validate(d, p[idx])
        & (d.duration <= 120)
        & ~pd.Series(h).duplicated().values
        & ~np.isin(h, hashes(x))
    )
    select = np.flatnonzero(valid)[:300000]
    if len(select) != 300000:
        raise ValueError("Insufficient support for the release sample")
    t = d.iloc[select].reset_index(drop=True)
    ids = idx[select]
    np.savez_compressed(
        out / "synthetic.npz",
        X=t.to_numpy(),
        y=y[ids],
        protocol=p[ids],
        parent=ids,
        factor=scale[select],
        features=FEATURES,
        classes=LABELS,
        is_synthetic=np.ones(len(ids), bool),
        usage="training_only",
    )
    rates = {}
    for k in range(8):
        a = t.loc[y[ids] == k].duration
        r = x.loc[(part == 0) & (y == k)].duration
        rates[LABELS[k]] = dict(
            train=len(r),
            synthetic=len(a),
            train_duration_p50=float(r.median()),
            synthetic_duration_p50=float(a.median()),
        )
    save(
        out / "generation.json",
        dict(
            seed=SEED,
            classes=rates,
            eligible=len(eligible),
            unique_parents=len(set(ids.tolist())),
            range=[0.80, 1.25],
            source="real.npz / part 0 only",
            method="time scaling. Family tags inherited as proxies. Correlated variants of real observations.",
        ),
    )


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("input", type=Path)
    a.add_argument("output", type=Path)
    args = a.parse_args()
    generate(args.input, args.output)
