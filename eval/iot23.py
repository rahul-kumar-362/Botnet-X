"""Offline IoT-23 behavior screen. Read only text flow summaries. Never replay traffic."""

import argparse
import hashlib
import ipaddress
import json
import math
from collections import Counter
from pathlib import Path

from core.rhythm import RhythmTracker

FIELDS = "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state local_orig local_resp missed_bytes history orig_pkts orig_ip_bytes resp_pkts resp_ip_bytes tunnel_parents label detailed-label".split()


def parse(parts):
    if len(parts) != len(FIELDS):
        raise ValueError("Unexpected column count")
    label, detail = parts[-2:]
    if label.lower() not in ("benign", "malicious"):
        raise ValueError("Missing IoT-23 labels")
    truth = (
        "benign"
        if label.lower() == "benign"
        else "c2"
        if detail == "C&C" or detail.startswith("C&C-")
        else "other"
    )
    t = float(parts[0])
    if not math.isfinite(t) or t <= 0:
        raise ValueError("Invalid timestamp")
    if parts[6] != "tcp":
        return t, None, truth
    src, dst = map(ipaddress.ip_address, (parts[2], parts[4]))
    port = int(parts[5])
    if (
        src.version != 4
        or dst.version != 4
        or not 0 < port <= 65535
        or dst.is_multicast
        or src == dst
    ):
        return t, None, truth
    duration = 0 if parts[8] == "-" else float(parts[8])
    missed = parts[14]
    state, history = parts[11], parts[15]
    if missed != "0" or not 0 <= duration <= 60 or not history.startswith("S"):
        return t, None, truth
    out, inc = (0 if v == "-" else int(v) for v in parts[9:11])
    if min(out, inc) < 0:
        raise ValueError("Invalid byte count")
    if "h" in history:
        result = "responded"
    elif state == "S0" and history == "S" and out == inc == 0:
        result = "unanswered"
    elif state == "REJ" and "r" in history:
        result = "refused"
    else:
        return t, None, truth
    return t, ((str(src), str(dst), port, None), t, result, out, inc), truth


def evaluate(path, max_rows=100000):
    records = []
    digest = hashlib.sha256()
    fields = False
    with path.open("rb") as file:
        while line := file.readline(16385):
            if len(line) > 16384:
                raise ValueError("Log line too long")
            digest.update(line)
            if line.startswith(b"#fields"):
                fields = line.decode().split()[1:] in (
                    FIELDS,
                    [*FIELDS[:-1], "det_label"],
                )
                if not fields:
                    raise ValueError("Expected labeled IoT-23 Zeek fields")
            if line.startswith(b"#") or not line.strip():
                continue
            if not fields or len(records) >= max_rows:
                raise ValueError(
                    "Missing header or input exceeds the small-scenario limit"
                )
            records.append(parse(line.decode().split()))
    if not records:
        raise ValueError("Empty file")
    tracker = RhythmTracker()
    counts = {
        k: Counter(rows=0, eligible=0, retry=0, periodic=0, spaced=0, regular_retry=0)
        for k in ("benign", "c2", "other")
    }
    matched = {name: set() for name in counts}
    for _, args, truth in sorted(records, key=lambda r: r[0]):
        counts[truth]["rows"] += 1
        if args is None:
            continue
        counts[truth]["eligible"] += 1
        # Labels are only for scoring, never a filter or a tracker input.
        evidence = tracker.attempt(*args)
        if evidence:
            matched[truth].add(args[0])
            counts[truth]["regular_retry"] += int(evidence.get("regular_bursts", False))
            counts[truth]["spaced"] += int(evidence.get("spaced", False))
            counts[truth]["retry" if "bursts" in evidence else "periodic"] += 1
    for name, groups in matched.items():
        counts[name]["matched_peer_services"] = len(groups)
    return dict(sha256=digest.hexdigest(), counts=counts, evictions=tracker.evictions)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logs", nargs="+", type=Path)
    args = parser.parse_args()
    try:
        results = [evaluate(path) for path in args.logs]
        if len({r["sha256"] for r in results}) != len(results):
            parser.error("Duplicate capture")
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(
        json.dumps(
            dict(
                scope="One tracker per file. Eligible TCP rows and review triggers, not incidents or accuracy. No local app, sensor or gateway context.",
                files=results,
            ),
            indent=2,
        )
    )
