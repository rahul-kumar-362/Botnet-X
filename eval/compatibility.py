"""Aggregate, offline diagnostics for a fitted CIC model. No evidence or weights change."""

from collections import Counter

import numpy as np

from core import model
from core.compat import FLAGS, category
from core.schema import CIC_TIME_COLS, FEATURES

GROUPS = {
    "flags": FLAGS,
    "windows": ("init_win_fwd", "init_win_bwd"),
    "timing": (*CIC_TIME_COLS, "pkt_rate", "byte_rate"),
    "packet_counts": ("fwd_pkts", "bwd_pkts"),
    "service": ("dst_port",),
}
GROUPS["payload"] = tuple(
    f for f in FEATURES if not any(f in group for group in GROUPS.values())
)


def transitions(before, after):
    """Keep movements in both directions, even when the net count is zero."""
    pairs = [(category(a), category(b)) for a, b in zip(before, after, strict=True)]
    return dict(
        still_unfamiliar=sum(a == b == "unfamiliar" for a, b in pairs),
        left_unfamiliar=sum(a == "unfamiliar" and b != "unfamiliar" for a, b in pairs),
        became_unfamiliar=sum(
            a != "unfamiliar" and b == "unfamiliar" for a, b in pairs
        ),
        changed_categories=sum(a != b for a, b in pairs),
    )


def distance_report(bundle, frame, scores, states):
    """Inspect the nearest reference gap and independently perturb each feature group.

    Replace one group with coordinates from the same original nearest neighbour,
    then recompute the full OOD gate, including neighbour search and mixture density.
    These hypothetical combinations can be physically impossible. Never score them as
    classifications or feed them into online detection.
    """
    if "nn" not in bundle or not hasattr(bundle["nn"], "_fit_X"):
        return None
    if list(frame.columns) != FEATURES or bundle["features"] != FEATURES:
        raise ValueError("Incompatible feature order")
    z = bundle["scaler"].transform(model._log_xform(frame))
    nn = bundle["nn"]
    nearest = nn._fit_X[nn.kneighbors(z, n_neighbors=1, return_distance=False)[:, 0]]
    delta = np.abs(z - nearest)
    outside = np.array([bool(g["ood_triggered"]) for g in scores])
    names = np.asarray(states)
    probes = {}
    for key, columns in GROUPS.items():
        idx = [FEATURES.index(col) for col in columns]
        probe = z.copy()
        probe[:, idx] = nearest[:, idx]
        probes[key] = model.reference_scores(bundle, probe)[0] < bundle.get(
            "ood_alpha", 0.01
        )
    report = {}
    for name in sorted(set(states)):
        mask = names == name
        flagged = mask & outside
        leads = Counter()
        for gap in delta[flagged]:
            biggest = gap.max()
            features = np.flatnonzero(np.isclose(gap, biggest, rtol=1e-9, atol=1e-12))
            feature = "tie" if len(features) > 1 else FEATURES[features[0]]
            leads[feature] += 1
        report[name] = dict(
            rows=int(mask.sum()),
            outside=int(flagged.sum()),
            largest_gap_when_outside=dict(leads.most_common()),
            substitutions={
                k: dict(
                    moved_inside=int((flagged & ~v).sum()),
                    moved_outside=int((mask & ~outside & v).sum()),
                )
                for k, v in probes.items()
            },
        )
    return report
