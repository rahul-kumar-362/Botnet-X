"""Offline Mirai-family holdout on two separate CICIoT2023-format CSV extracts."""

import argparse
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

# Strict feature allowlist. Never infer a mapping into the live 34-feature model.
FIELDS = [
    "flow_duration",
    "Header_Length",
    "Rate",
    "Min",
    "Max",
    "AVG",
    "Std",
    "Tot size",
    "Number",
    "Tot sum",
]
BENIGN = "BenignTraffic"
MIRAI = {"Mirai-greeth_flood", "Mirai-greip_flood", "Mirai-udpplain"}


def read(path):
    if path.stat().st_size > 128 * 1024 * 1024:
        raise ValueError("Use bounded extracts up to 128 MiB")
    frame = pd.read_csv(path, usecols=[*FIELDS, "label"], nrows=100001)
    if len(frame) > 100000 or frame.empty or frame.label.isna().any():
        raise ValueError("Expected 1–100,000 labeled rows")
    x = frame[FIELDS].to_numpy(dtype=float)
    if not np.isfinite(x).all() or (x < 0).any():
        raise ValueError("Invalid numeric features")
    return frame


def test_family(train, test):
    # No calibration, parameter selection or early stopping on this test set.
    family = train.label.str.contains("mirai", case=False, regex=False)
    pool = train.loc[~family].copy()
    pool["positive"] = pool.label != BENIGN
    ambiguous = pool.groupby(FIELDS, dropna=False).positive.transform("nunique") > 1
    pool = pool.loc[~ambiguous].drop_duplicates(FIELDS)
    if pool.positive.nunique() != 2:
        raise ValueError("Need benign and non-Mirai attack training rows")
    clf = RandomForestClassifier(
        n_estimators=100,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=1,
    )
    clf.fit(pool[FIELDS], pool.positive)
    targets = test.loc[test.label.isin({BENIGN, *MIRAI})]
    seen = pd.MultiIndex.from_frame(targets[FIELDS]).isin(
        pd.MultiIndex.from_frame(pool[FIELDS])
    )
    fresh = targets.loc[~seen]
    if not fresh.label.isin(MIRAI).any() or BENIGN not in set(fresh.label):
        raise ValueError("Need disjoint Mirai and benign test rows")

    def counts(rows):
        return {
            name: dict(rows=len(g), flagged=int(clf.predict(g[FIELDS]).sum()))
            for name, g in rows.groupby("label")
        }

    return dict(
        training_rows=len(pool),
        benign_training=int((~pool.positive).sum()),
        excluded_family_rows=int(family.sum()),
        conflicting_train_rows=int(ambiguous.sum()),
        exact_matches_removed=int(seen.sum()),
        other_test_rows_ignored=len(test) - len(targets),
        per_label=counts(fresh),
        unique_per_label=counts(fresh.drop_duplicates([*FIELDS, "label"])),
    )


def evaluate(a, b):
    left, right = read(a), read(b)
    hashes = [hashlib.sha256(path.read_bytes()).hexdigest() for path in (a, b)]
    if hashes[0] == hashes[1]:
        raise ValueError("Choose different extracts")
    return dict(
        scope="Cross-file binary screening, Mirai excluded from both fits. Samples may share source captures. No live calibration or deployment.",
        features=FIELDS,
        sha256=hashes,
        train_a_test_b=test_family(left, right),
        train_b_test_a=test_family(right, left),
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("first", type=Path)
    p.add_argument("second", type=Path)
    args = p.parse_args()
    print(json.dumps(evaluate(args.first, args.second), indent=2))
