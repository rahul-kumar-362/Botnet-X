"""Fit and evaluate a native packet-feature baseline from independent labelled PCAPs.
Research only. The live service never loads this report as a model.
"""

import argparse, hashlib, json
from pathlib import Path
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from threadpoolctl import threadpool_limits
from lab11.native import validate_capture, MAX_CAPTURES

FEATURES = (
    "protocol",
    "port",
    "duration",
    "forward_packets",
    "reverse_packets",
    "forward_payload",
    "reverse_payload",
    "first_flags",
    "state",
)
STATES = ("unanswered", "refused", "responded", "partial", "datagram")
CAP = 200000


def vector(row):
    f = row["features"]
    return (
        int(row["proto"] == "UDP"),
        int(f["dst_port"]),
        *[
            round(float(np.log1p(f[k])), 6)
            for k in ("duration", "fwd_pkts", "bwd_pkts", "fwd_bytes", "bwd_bytes")
        ],
        row.get("first_flags", -1),
        STATES.index(row["capture_state"]),
    )


def partitions(manifest):
    entries = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_CAPTURES:
        raise ValueError("Manifest must contain 1 to 100 entries")
    parts = {k: [] for k in ("fit", "calibration", "test")}
    sessions = {k: [0, 0] for k in parts}
    seen = set()
    n = 0
    for item in entries:
        if not isinstance(item, dict) or set(item) != {"path", "label", "split"}:
            raise ValueError("Every capture needs path, label, split")
        split = item["split"]
        label = {"expected": 0, "threat": 1}.get(item["label"])
        if split not in parts or label is None:
            raise ValueError("Invalid split or label")
        p = (manifest.parent / item["path"]).resolve()
        with p.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        if digest in seen:
            raise ValueError("Capture content repeated across manifest entries")
        seen.add(digest)

        def sink(row):
            nonlocal n
            if not row["capture_gap"]:
                n += 1
                if n > CAP:
                    raise ValueError(
                        "Native validation capped at 200,000 included observations"
                    )
                parts[split].append((vector(row), label))

        before = n
        validate_capture(p, item["label"], sink)
        if n == before:
            raise ValueError("A labelled capture had no eligible native observations")
        sessions[split][label] += 1
    return parts, sessions


def unique(rows, exclude):
    labels = {}
    overlaps = 0
    for x, y in rows:
        if x in exclude:
            overlaps += 1
            continue
        labels.setdefault(x, set()).add(y)
    values = [(x, next(iter(v))) for x, v in labels.items() if len(v) == 1]
    return values, overlaps, sum(len(v) > 1 for v in labels.values())


def evaluate(parts, sessions):
    # Keep every test feature vector outside fitting and calibration, even if
    # its conflicting training labels would have been removed.
    exposure = set()
    clean = {}
    stats = {}
    for split, rows in parts.items():
        selected, overlap, conflict = unique(rows, exposure)
        exposure.update(x for x, _ in rows)
        counts = [sum(y == k for _, y in selected) for k in (0, 1)]
        stats[split] = dict(
            captures=sessions[split],
            distinct=counts,
            raw=len(rows),
            earlier_split_matches=overlap,
            conflicting_inputs=conflict,
        )
        clean[split] = selected
    report = dict(
        format="bx11-native-training-v1",
        features=list(FEATURES),
        data=stats,
        deployment=False,
    )
    # Minimum support avoids a misleading accuracy result on a tiny test.
    if any(
        min(sessions[k]) < (2 if k == "fit" else 1) or min(stats[k]["distinct"]) < 100
        for k in parts
    ):
        return dict(
            report,
            status="insufficient distinct labelled observations or independent captures",
        )

    def arrays(k):
        x, y = zip(*clean[k])
        return np.asarray(x), np.asarray(y)

    x, y = arrays("fit")
    model = HistGradientBoostingClassifier(
        max_iter=80,
        max_leaf_nodes=15,
        early_stopping=False,
        random_state=11,
        class_weight="balanced",
    )
    with threadpool_limits(limits=2):
        model.fit(x, y)
        cx, cy = arrays("calibration")
        threshold = float(
            np.quantile(model.predict_proba(cx[cy == 0])[:, 1], 0.99, method="higher")
        )
        tx, ty = arrays("test")
        pred = model.predict_proba(tx)[:, 1] > threshold
    return dict(
        report,
        status="evaluated; external validation required",
        threshold=threshold,
        test=dict(
            positives=int(ty.sum()),
            negatives=int((ty == 0).sum()),
            hits=int((pred & (ty == 1)).sum()),
            false_alarms=int((pred & (ty == 0)).sum()),
        ),
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    result = evaluate(*partitions(args.manifest))
    with args.output.open("x", encoding="utf8") as f:
        json.dump(result, f, indent=2, allow_nan=False)
    print(result["status"])
