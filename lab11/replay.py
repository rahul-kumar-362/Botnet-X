"""Audit actual shared behaviour rules against sampled labelled Zeek summaries.

No network I/O. No training or threshold fitting from these samples.
The logs have different flow/session boundaries from the Windows collector.
Labels apply to rows, not individual behavioural findings.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
from ipaddress import IPv4Address
from core.live import CaptureTracker
from lab07.audit import sha, save

ROOT = Path(__file__).resolve().parents[1]


def events(path):
    rows = []
    skipped = 0
    with path.open() as f:
        for line in f:
            if not line.strip() or line.startswith("#"):
                continue
            r = line.split()
            try:
                if len(r) != 23 or r[6] not in ("tcp", "udp"):
                    raise ValueError
                t = float(r[0])
                src, dst = str(IPv4Address(r[2])), str(IPv4Address(r[4]))
                port = int(r[5])
                fp, bp = int(r[16]), int(r[18])
                duration = 0.0 if r[8] == "-" else float(r[8])
                if not (
                    0 < port <= 65535
                    and fp > 0
                    and bp >= 0
                    and duration >= 0
                    and duration <= 86400
                ):
                    raise ValueError
                label = {"benign": 0, "malicious": 1}[r[-2].lower()]
                gap = int(r[14]) != 0
                proto = r[6].upper()
                state = (
                    "datagram"
                    if proto == "UDP"
                    else "unanswered"
                    if r[11] == "S0" and bp == 0
                    else "refused"
                    if r[11] == "REJ" and bp
                    else "responded"
                    if r[11] in ("SF", "S1", "S2", "S3", "RSTO", "RSTR") and bp
                    else "partial"
                )
                rows.append(
                    (t + duration, src, dst, port, fp, bp, proto, state, gap, label)
                )
            except (ValueError, KeyError, IndexError, OverflowError):
                skipped += 1
    rows.sort(key=lambda x: x[0])
    return rows, skipped


def evaluate(rows):
    tracker = CaptureTracker()
    records = Counter()
    positives = set()
    hits = set()
    for t, src, dst, port, fp, bp, proto, state, gap, label in rows:
        f = dict(dst_port=port, fwd_pkts=fp, bwd_pkts=bp)
        flags, _, _ = tracker.assess(src, dst, t, f, state, proto=proto, gap=gap)
        kind = "positive" if label else "negative"
        records[f"{proto}_{kind}"] += 1
        key = (src, int(t // 60), proto)
        if label:
            positives.add(key)
        if flags:
            records[f"{proto}_{kind}_flagged"] += 1
            if label:
                hits.add(key)
    records["positive_host_minutes"] = len(positives)
    records["positive_host_minutes_with_flagged_positive"] = len(hits)
    return dict(records)


def run(folder):
    report = {}
    totals = Counter()
    for item in json.loads((ROOT / "lab07/flow_sources.json").read_text()):
        name = item["name"]
        if not name.startswith(("iot-", "home-")):
            continue
        path = folder / name
        if sha(path) != item["sha256"]:
            raise ValueError(f"Mismatched sampled capture {name}")
        rows, skipped = events(path)
        counts = evaluate(rows)
        counts["excluded"] = skipped
        totals.update(counts)
        report[name] = counts
        print(name, counts, flush=True)
    return dict(
        format="bx11-behaviour-v1",
        source="IoT-23 sampled connection logs",
        deployment="deterministic review alerts",
        scenarios=report,
        totals=dict(totals),
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    save(a.output, run(a.folder))
