"""Local, read-only Ethernet PCAP validation with the exact live decoder and rule engine.

A manifest lists one or more independently labelled, homogeneous captures.
Nothing is transmitted; only aggregate metrics leave this command.
"""

import argparse
from collections import Counter
import hashlib, json, math
from pathlib import Path
from unittest.mock import patch
import dpkt
import capture
from core.detector import Detector, Flow
from core.live import CAPTURE_POLICY

MAX_CAPTURES = 100


def validate_capture(file, label, feature_sink=None):
    if label not in ("expected", "threat", "unknown"):
        raise ValueError("Invalid label")
    if capture.flows or capture.pipeline is not None:
        raise RuntimeError("Run in a fresh process")
    findings = Counter()
    skipped = Counter()
    detector = Detector(live=True)
    last = None
    marker = None
    last_gap = float("-inf")
    count = 0

    def emit(f, end="partial"):
        nonlocal count
        row = capture.summarize(f, end)
        row["capture_gap"] = last_gap >= row["ts"] - 90
        count += 1
        if feature_sink is not None:
            feature_sink(row)
        score = detector.score(Flow(uid=f"evaluation-{count}", **row))
        findings["observations"] += 1
        if score["alert"]:
            findings["alerts"] += 1
            findings["rule:" + score["title"]] += 1
        if score.get("capture_gap"):
            findings["gap_observations"] += 1
        findings[score["proto"]] += 1

    try:
        with file.open("rb") as handle, patch.object(capture, "emit", emit):
            reader = dpkt.pcap.Reader(handle)
            if reader.datalink() != dpkt.pcap.DLT_EN10MB:
                raise ValueError("Ethernet PCAP required")
            for ts, raw in reader:
                ts = float(ts)
                if (
                    not math.isfinite(ts)
                    or ts <= 0
                    or ts >= 4102444800
                    or last is not None
                    and ts < last
                ):
                    raise ValueError(
                        "PCAP requires monotonically ordered, valid timestamps"
                    )
                last = ts

                def rejected(reason):
                    nonlocal last_gap
                    skipped[reason] += 1
                    if reason != "ipv6":
                        last_gap = ts

                h = capture.decode(ts, raw, rejected)
                if marker is None or ts - marker >= 2:
                    capture.flush(now=ts)
                    marker = ts
                if h is not None:
                    capture.process(h)
                    findings["packets"] += 1
            if last is not None:
                capture.flush(True, now=last)
    finally:
        capture.flows.clear()
        capture.buffered = 0
    return dict(label=label, counts=dict(findings), skipped=dict(skipped))


def run(manifest):
    spec = json.loads(manifest.read_text(encoding="utf8"))
    if not isinstance(spec, list) or not 1 <= len(spec) <= MAX_CAPTURES:
        raise ValueError("Manifest must contain 1 to 100 entries")
    result = []
    seen = set()
    totals = {k: Counter() for k in ("expected", "threat", "unknown")}
    for i, item in enumerate(spec, 1):
        if not isinstance(item, dict) or set(item) != {"path", "label"}:
            raise ValueError("Each entry requires path and label")
        p = (manifest.parent / item["path"]).resolve()
        if not p.is_file():
            raise ValueError("Capture file missing")
        with p.open("rb") as handle:
            digest = hashlib.file_digest(handle, "sha256").hexdigest()
        if digest in seen:
            raise ValueError("Duplicate capture content in manifest")
        seen.add(digest)
        report = validate_capture(p, item["label"])
        result.append(dict(index=i, **report))
        totals[item["label"]].update(report["counts"])
        totals[item["label"]]["captures"] += 1
        totals[item["label"]]["captures_with_alert"] += int(
            report["counts"].get("alerts", 0) > 0
        )
    return dict(
        format="bx11-native-v1",
        policy=CAPTURE_POLICY,
        scope="Local packet replay; operator-supplied labels; no AI",
        totals={k: dict(v) for k, v in totals.items()},
        captures=result,
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    # Refuse to overwrite a previous validation or the input captures.
    report = run(args.manifest)
    with args.output.open("x", encoding="utf8") as f:
        json.dump(report, f, indent=2, allow_nan=False)
        f.write("\n")
    print("Saved aggregate native packet validation:", args.output)
