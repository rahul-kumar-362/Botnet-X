"""Heuristic input-shift monitoring, independent of classifier accuracy."""

from math import log
from bisect import bisect_right
from collections import Counter


def population_shift(events):
    """Compare two disjoint windows for a consistent collector and model."""
    if not events:
        return None

    def key(e):
        return (e["collector"], e.get("model"), e.get("policy"))

    recent = [e for e in events if key(e) == key(events[0])][:400]
    if len(recent) < 400:
        return None
    bins = [100, 500, 1500, 5000, 25000, 100000, 1000000]

    def profile(rows):
        counts = Counter(bisect_right(bins, e["bytes"]) for e in rows)
        return [
            (counts[i] + 0.5) / (len(rows) + 0.5 * (len(bins) + 1))
            for i in range(len(bins) + 1)
        ]

    new, old = profile(recent[:200]), profile(recent[200:])
    psi = sum((a - b) * log(a / b) for a, b in zip(new, old))
    return dict(
        psi=round(psi, 4),
        review=psi >= 0.25,
        collector=recent[0]["collector"],
        size=200,
    )
