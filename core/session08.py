"""End-of-session collector diagnostics. Only aggregate counters leave the worker."""

import json
from datetime import datetime
from pathlib import Path

from core.launcher import VERSION

COUNTERS = (
    "seconds",
    "packets",
    "delivered",
    "packet_drops",
    "flow_drops",
    "unconfirmed",
    "early_flushes",
    "fragments",
    "incomplete_frames",
    "ipv6_seen",
    "packet_peak",
    "flow_peak",
    "packet_queue",
    "flow_queue",
    "max_lag_ms",
    "diagnostics",
    "diagnostic_error",
)


def summary(worker):
    health = worker.snapshot()
    values = health.model_dump(include=set(COUNTERS))
    values["health_errors"] = worker.health_errors
    issues = [
        name
        for name in (
            "packet_drops",
            "flow_drops",
            "unconfirmed",
            "early_flushes",
            "fragments",
            "incomplete_frames",
            "packet_queue",
            "flow_queue",
            "diagnostic_error",
            "health_errors",
        )
        if values[name]
    ]
    if health.phase != "stopped":
        issues.append("incomplete_session")
    if not worker.final_health_sent:
        issues.append("missing_final_update")
    status = (
        "review"
        if issues
        else ("no_data" if not health.packets or not health.delivered else "ok")
    )
    return {
        "schema": "bx08-session-v1",
        "version": VERSION,
        "phase": health.phase,
        "delivery": status,
        "issues": issues,
        "counters": values,
    }


def save_report(worker, folder):
    """Never obscure a delivery exception with an error writing the report."""
    report = summary(worker)
    status = report["delivery"]
    if status == "review":
        print("[REVIEW] Check collector delivery:", ", ".join(report["issues"]))
    elif status == "no_data":
        print("[NO DATA] No completed traffic sample. Check the adapter and Npcap.")
    else:
        print(
            "[OK] Internal delivery checks passed. Driver losses and detection accuracy are unknown."
        )
    filename = datetime.now().strftime("v08-health-%Y%m%d-%H%M%S-%f.json")
    path = Path(folder) / filename
    try:
        with path.open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, allow_nan=False)
            stream.write("\n")
    except OSError:
        print(
            "[WARN] Unable to save the collector report. Check disk space and folder permissions."
        )
        return None
    print("Local delivery report:", path)
    return path
