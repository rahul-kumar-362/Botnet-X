"""Import labelled CIC feature records into the local offline replay workspace.

This replays observations, not packets. Labels remain client-side, and the
surrogate addresses, protocol and clock are used only to populate the console.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import time
import uuid

import httpx

from core.detector import Flow
from core.schema import KNOWN_CLASSES, UNSEEN_FAMILIES

DEFAULT_FILE = Path("data/cic_replay_sample.jsonl")
API = "http://127.0.0.1:8765"
MAX_ROWS = 800  # One bounded batch fits within the overview evidence limit.
LABELS = set(KNOWN_CLASSES) | set(UNSEEN_FAMILIES)


def make_flow(features, index, timestamp, batch):
    # The public CIC CSVs do not contain source/destination addresses or a
    # protocol field. Unique documentation addresses avoid implying real hosts
    # or manufacturing repeated activity from any particular host.
    net = "192.0.2" if index // 254 % 2 == 0 else "198.51.100"
    if index >= 508:
        # The rest of the bounded batch uses the IPv6 documentation prefix.
        src = f"2001:db8::{index + 1:x}"
    else:
        src = f"{net}.{index % 254 + 1}"
    return Flow(
        src=src,
        dst=f"203.0.113.{index % 254 + 1}",
        collector="flow",
        proto=(
            "TCP"
            if features.get("init_win_fwd", -1) >= 0
            or features.get("init_win_bwd", -1) >= 0
            else "UDP"
        ),
        features=features,
        uid=f"cic-replay-{batch}-{index:04d}",
        ts=timestamp,
    ).model_dump(mode="json")


def read_sample(path, limit=MAX_ROWS):
    if not 1 <= limit <= MAX_ROWS:
        raise ValueError(f"Limit must be between 1 and {MAX_ROWS}")
    rows = []
    with Path(path).open(encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue
            row = json.loads(line)
            if set(row) != {"label", "features"} or row["label"] not in LABELS:
                raise ValueError(f"Invalid labelled feature record {len(rows) + 1}")
            make_flow(row["features"], len(rows), 1700000000, "validate")
            rows.append(row)
            if len(rows) == limit:
                break
    if not rows:
        raise ValueError("No observations in sample")
    return rows


def auth(key):
    return {"Authorization": f"Bearer {key}"}


def request(client, method, url, **kwargs):
    # A retry reuses the same observation UID, making a lost reply safe.
    for attempt in range(3):
        try:
            response = client.request(method, url, **kwargs)
        except httpx.TransportError:
            if attempt == 2:
                raise
            time.sleep(1 + attempt)
            continue
        if response.status_code == 429 and attempt < 2:
            time.sleep(16)
            continue
        response.raise_for_status()
        return response.json()


def run(client, keys, rows, expected_model=None, progress=print):
    viewer = auth(keys["viewer"])
    sensor = auth(keys["sensor"])
    overview = "/api/overview/replay"
    before = request(client, "GET", overview, headers=viewer)
    active = before.get("model") or {}
    model_id = active.get("id")
    if not model_id or active.get("source") != "CIC-IDS-2017":
        raise RuntimeError("Activate a CIC-IDS-2017 model and restart the service first.")
    if expected_model and model_id != expected_model:
        raise RuntimeError(f"Expected model {expected_model}; server has {model_id}.")
    if not 1 <= len(rows) <= MAX_ROWS:
        raise ValueError(f"Import between 1 and {MAX_ROWS} rows")
    batch = uuid.uuid4().hex[:12]
    # Synthetic replay times cover a few minutes. Put the entire batch after
    # the last replay timestamp, so the dashboard window includes the batch.
    start = max(
        time.time() - len(rows) * 2,
        float(before.get("last") or 0) + 1,
    )
    flows = [
        make_flow(row["features"], i, start + 2 * i, batch)
        for i, row in enumerate(rows)
    ]
    for i, flow in enumerate(flows, 1):
        request(client, "POST", "/api/flows/replay", headers=sensor, json=flow)
        if i % 50 == 0 or i == len(flows):
            progress(f"Accepted {i}/{len(flows)} replay observations")

    after = request(client, "GET", overview, headers=viewer)
    by_uid = {event["uid"]: event for event in after["events"]}
    selected = [by_uid.get(flow["uid"]) for flow in flows]
    if any(event is None for event in selected):
        raise RuntimeError("Imported rows are outside the retained dashboard window.")
    if any(event.get("model") != model_id for event in selected):
        raise RuntimeError("Imported rows did not all use the selected ML model.")

    counts = Counter()
    family = {}
    for row, event in zip(rows, selected):
        truth = row["label"]
        prediction = event["prediction"]
        f = family.setdefault(truth, Counter())
        f["rows"] += 1
        f["unknown"] += int(prediction.startswith("UNKNOWN_"))
        f["exact"] += int(prediction == truth)
        f["alerts"] += int(event["alert"])
        counts["model_events"] += 1
        counts["alerts"] += int(event["alert"])
        counts["explained"] += int(bool(event.get("shap")))
        if truth in KNOWN_CLASSES:
            counts["known"] += 1
            counts["known_exact"] += int(prediction == truth)
        else:
            counts["held_out"] += 1
            counts["held_out_unknown"] += int(prediction.startswith("UNKNOWN_"))
    return {
        "model": model_id,
        "batch": batch,
        "summary": dict(counts),
        "families": {name: dict(f) for name, f in sorted(family.items())},
        "shift": after.get("shift"),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", type=Path, default=DEFAULT_FILE)
    parser.add_argument("--limit", type=int, default=MAX_ROWS)
    parser.add_argument("--model", help="Expected active CIC model ID")
    args = parser.parse_args()
    try:
        rows = read_sample(args.file, args.limit)
        keys = json.loads(Path("data/access.json").read_text(encoding="utf-8"))
        print("Offline replay only. Labels remain local; no attack traffic or capture.")
        print("Addresses and timestamps are simulated; protocol is inferred.")
        with httpx.Client(base_url=API, trust_env=False, timeout=20) as client:
            result = run(client, keys, rows, expected_model=args.model)
        report = Path("data") / f"cic-replay-{result['batch']}.json"
        report.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps(result["summary"], indent=2))
        print(f"Model: {result['model']}")
        print(f"Saved local results to {report}")
        print("Open the Replay workspace to review alerts and explanations.")
    except (OSError, ValueError, KeyError, RuntimeError, httpx.HTTPError) as exc:
        raise SystemExit(f"Replay failed: {exc}") from None


if __name__ == "__main__":
    main()
