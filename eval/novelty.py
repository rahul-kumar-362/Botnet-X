"""Offline packet-shape novelty baseline. No classifier, rule or calibration writes."""

import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.neighbors import KDTree
from sklearn.preprocessing import StandardScaler

from eval.reliability import holdout_frames

SHAPE = [
    direction + "_" + feature
    for direction in ("fwd", "bwd")
    for feature in ("pkts", "bytes", "pkt_min", "pkt_max", "pkt_mean")
]


def unseen(frame, reference):
    """Remove exact matches in just the features this candidate can see."""
    return frame.loc[
        ~pd.MultiIndex.from_frame(frame[SHAPE]).isin(
            pd.MultiIndex.from_frame(reference[SHAPE])
        )
    ]


def experiment(cache):
    pool, test, raw_overlap = holdout_frames(cache)
    benign = pool.loc[pool.Label == "BENIGN"]
    thursday = benign.SourceFile.str.startswith("Thursday-")
    fit = benign.loc[~thursday].drop_duplicates(SHAPE)
    calibration = unseen(benign.loc[thursday], fit).drop_duplicates(SHAPE)
    novel = unseen(test, benign)
    if len(fit) < 5 or len(calibration) < 100 or set(novel.Label) != {"BENIGN", "Bot"}:
        raise ValueError("Insufficient disjoint fit, calibration or test rows")

    def x(frame):
        return np.log1p(frame[SHAPE].to_numpy(dtype=float))

    scaler = StandardScaler().fit(x(fit))
    tree = KDTree(scaler.transform(x(fit)))

    def score(frame):
        return tree.query(scaler.transform(x(frame)), k=5)[0].mean(axis=1)

    cal = np.sort(score(calibration))

    def tally(group):
        # Conservative rank in the disjoint Thursday reference. Freeze before Friday.
        p = (1 + len(cal) - np.searchsorted(cal, score(group), side="left")) / (
            1 + len(cal)
        )
        return dict(
            rows=len(group),
            suggested_at_1pct=int((p <= 0.01).sum()),
            suggested_at_5pct=int((p <= 0.05).sum()),
        )

    return dict(
        scope="Capped CIC-IDS-2017. Monday-Wednesday benign fit, Thursday benign ranks, Friday morning test. Distances measure novelty only. No live calibration.",
        features=SHAPE,
        fit_unique=len(fit),
        calibration_unique=len(calibration),
        full_feature_overlap_removed=raw_overlap,
        additional_shape_overlap_removed=len(test) - len(novel),
        test={k: tally(g) for k, g in novel.groupby("Label")},
        unique_per_label={
            k: tally(g.drop_duplicates(SHAPE)) for k, g in novel.groupby("Label")
        },
    )


if __name__ == "__main__":
    print(
        json.dumps(experiment(pd.read_pickle(Path("data/cic_dataset.pkl"))), indent=2)
    )
