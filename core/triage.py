"""Partition a bounded snapshot for review. Never write labels or alter rule decisions."""

from collections import Counter, defaultdict
from ipaddress import IPv4Address

MIN_REPEATS = 3
MAX_PAUSE = 300
PRIORITY = (
    "alert",
    "threat",
    "gap",
    "suggestion",
    "error",
    "later",
    "retries",
    "reset",
    "one_way",
    "unknown",
    "mixed",
    "reverse",
    "partial",
    "other",
)


def classify(g):
    c, s = g["counts"], g["states"]
    for k, signals in (
        ("alert", ("alerts",)),
        ("threat", ("threat",)),
        ("gap", ("gaps",)),
        ("suggestion", ("class", "ambiguous")),
        ("error", ("errors",)),
    ):
        if any(c.get(x) for x in signals):
            return k
    if g["proto"] == "UDP":
        f, b = c.get("one_way", 0), c.get("reverse", 0)
        if f + b != c["rows"]:
            return "unknown"
        return "mixed" if f and b else "reverse" if b else "one_way"
    if g["proto"] == "TCP":
        if s.get("unanswered") and s.get("responded"):
            last_failed = max(m[1] for m in g["members"] if m[3] == "unanswered")
            if any(m[3] == "responded" and m[1] > last_failed for m in g["members"]):
                return "later"
        if s.get("refused"):
            return "reset"
        if s.get("unanswered") == c["rows"] and c["rows"] >= MIN_REPEATS:
            return "retries"
        if s.get("partial"):
            return "partial"
    return "other"


def merge_key(g):
    c = g["counts"]
    if (
        not g["sensor"]
        or g["src"] != g["sensor"]
        or not g["app"]
        or g["lookup"] != "matched"
        or not g["model"]
        or c.get("unfamiliar") != c["rows"]
        or c.get("one_way") != c["rows"]
        or c.get("expected")
        or g["volume"]
    ):
        return None
    try:
        addr = IPv4Address(g["dst"])
    except ValueError:
        return None
    if addr.is_multicast or addr.is_unspecified or addr.is_loopback:
        return None
    return (g["sensor"], g["src"], g["app"], g["port"], g["model"], int(addr) >> 8)


def build(groups):
    # Each list index is local to this snapshot. Keep all source groups intact.
    lanes = defaultdict(list)
    candidates = defaultdict(list)
    for i, g in enumerate(groups):
        lane = classify(g)
        key = merge_key(g) if lane == "retries" else None
        if key is None:
            lanes[lane].append([i])
        else:
            candidates[key].append(i)
    for indices in candidates.values():
        # Bound the difference between last-seen times against a fixed anchor.
        block = []
        for i in sorted(indices, key=lambda x: groups[x]["last"], reverse=True):
            if not block or groups[block[0]]["last"] - groups[i]["last"] > MAX_PAUSE:
                block = []
                lanes["retries"].append(block)
            block.append(i)
    out = []
    for name in PRIORITY:
        if name not in lanes:
            continue
        bundles = lanes[name]

        def count(bundle):
            return sum(groups[i]["counts"]["rows"] for i in bundle)

        bundles.sort(key=lambda x: (-count(x), min(x)))
        totals = Counter()
        for bundle in bundles:
            for i in bundle:
                totals.update(groups[i]["counts"])
        out.append(
            dict(
                name=name,
                bundles=bundles,
                rows=totals["rows"],
                unfamiliar=totals["unfamiliar"],
                pending=totals["pending"],
            )
        )
    return out
