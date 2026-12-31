"""Local, offline three-behaviour audit. No network requests or enforcement."""

import argparse
import json
from collections import deque
from pathlib import Path

import numpy as np
import pandas as pd

from core import model, response
from core.live import CaptureTracker
from core.rhythm import RhythmTracker
from lab11.native import validate_capture
from training.dataset import digest, project
from training.portable import load

KINDS = ("scan", "ssh", "beacon")


def investigate(rows, bundle, ssh_min=6, criticality=1.0):
    if not rows:
        return [], {}
    tracker, rhythm, attempts = CaptureTracker(), RhythmTracker(), deque()
    rows = sorted(rows, key=lambda r: r["ts"])
    frame = pd.DataFrame([r["features"] for r in rows])[bundle["features"]]
    x = project(frame, "windows23")
    if not np.isfinite(x.values).all():
        raise ValueError("Invalid feature row")
    changes = (~np.isclose(frame.values, x.values, rtol=1e-5, atol=1e-7)).sum(axis=0)
    trace = []
    names = bundle["class_names"]
    for i, (row, g) in enumerate(zip(rows, model.gate(bundle, x), strict=True)):
        src, dst, t, f, state = (
            row[k] for k in ("src", "dst", "ts", "features", "capture_state")
        )
        port = int(f["dst_port"])
        gap = row["capture_gap"]
        details = {}
        flags, _, _ = tracker.assess(src, dst, t, f, state, details=details, gap=gap)
        rules = {}
        if "port_sweep" in flags:
            rules["scan"] = details["port_sweep"]
        if gap:
            attempts.clear()
            rhythm.clear()
        if state == "responded" and not gap:
            if port == 22:
                attempts.append(t)
                while t - attempts[0] > 90:
                    attempts.popleft()
                if len(attempts) >= ssh_min:
                    rules["ssh"] = {
                        "responded_connections_90s": len(attempts),
                        "authentication": "unverified",
                    }
            if f["fwd_bytes"] and f["bwd_bytes"]:
                evidence = rhythm.observe(
                    (src, dst, port), t - f["duration"], f["fwd_bytes"] + f["bwd_bytes"]
                )
                if evidence:
                    rules["beacon"] = evidence
        status = g["status"]
        label = names[g["cls"]] if status == "known" else status
        ai = set()
        if not gap and label == "PortScan":
            ai.add("scan")
        if not gap and label == "SSH-Patator" and port == 22:
            ai.add("ssh")
        # A generic Bot class cannot establish periodicity.
        alerts = {
            k: ("both" if k in ai and k in rules else "AI" if k in ai else "rule")
            for k in KINDS
            if k in ai or k in rules
        }
        risk = float(
            tracker.record_outcome(
                src, status, g["cls"], g["anom_score"], list(rules), bool(rules)
            )
        )
        item = {
            "time": t,
            "state": state,
            "port": port,
            "gap": gap,
            "features": f,
            "model": label,
            "conformal": g["set_classes"],
            "ood_p": float(g["ood_pval"]),
            "rules": rules,
            "alerts": alerts,
            "risk": risk,
            "review": bool(alerts or status != "known" or gap),
        }
        if item["review"]:
            top, values = model.explain(bundle, x.iloc[[i]])
            _, cost = response.choose_action(
                g["proba"],
                status,
                names,
                criticality,
                g["set_classes"],
                g["anom_score"],
                risk,
            )
            # Restrict recommendations. No action is ever sent to a device.
            allowed = 4 if "both" in alerts.values() else 3 if rules else 1
            if gap or status != "known":
                allowed = 1
            item.update(
                shap_for=names[top],
                shap=dict(sorted(values.items(), key=lambda p: -abs(p[1]))[:4]),
                simulated_costs=dict(zip(response.ACTIONS, cost.tolist())),
                simulated_recommendation=response.ACTIONS[int(cost[:allowed].argmin())],
            )
        trace.append(item)
    return trace, dict(zip(x.columns, changes.tolist()))


def summarize(clips):
    totals = {
        k: {
            "detected": 0,
            "missed": 0,
            "false_alerts": 0,
            "negatives": 0,
            "no_visible_positive": 0,
        }
        for k in KINDS
    }
    for c in clips:
        found = {k for item in c["trace"] for k in item["alerts"]}
        for k, counts in totals.items():
            if c["label"] == k:
                counts["detected" if k in found else "missed"] += 1
                counts["no_visible_positive"] += int(not c["trace"])
            else:
                counts["negatives"] += 1
                counts["false_alerts"] += int(k in found)
    return totals


def audit(manifest, folder, out, frozen=None):
    spec = json.loads(manifest.read_text(encoding="utf-8-sig"))
    prior = json.loads(frozen.read_text()) if frozen else {}
    session = spec["session"]
    policy = digest(Path(__file__))
    signature = {
        k: digest(folder / k) for k in ("classifier.ubj", "gate.npz", "manifest.json")
    }
    if not session or not spec["clips"] or out.exists():
        raise ValueError("Need a named session, clips and a new output")
    if frozen and (
        prior["stage"] != "development"
        or prior["session"] == session
        or prior["model"] != signature
        or prior["policy"] != policy
        or prior["ssh_min"] not in (4, 6, 8)
    ):
        raise ValueError("Need independent session and frozen development model")
    if (
        signature["classifier.ubj"]
        != "40bfae5916420e77030ab4758a52cdf07edfe43880c11e8d7248df7d993e0950"
        or signature["gate.npz"]
        != "30ff755032b7095ed026778948368a519e4b5014fb5d65515f36abe966071606"
    ):
        # A local rebuild passes if real23_only matched the split and every
        # development decision for exactly these files.
        local = folder.parent / "check.json"
        check = json.loads(local.read_text()) if local.is_file() else {}
        rebuilt = (
            folder.name == "real23"
            and check.get("split_match") is True
            and check.get("development_match") is True
            and check.get("model_sha256") == signature
        )
        checks = {} if rebuilt else json.loads(
            (folder.parent / "sha256.json").read_text()
        )
        if not rebuilt and (
            any(checks.get("real23/" + k) != v for k, v in signature.items())
            or folder.name != "real23"
            or not (folder.parent / "evidence.json").is_file()
            or json.loads((folder.parent / "evidence.json").read_text())
            != json.loads(
                (
                    Path(__file__).resolve().parents[1] / "docs/phase-1-evidence.json"
                ).read_text()
            )
        ):
            raise ValueError("Use the verified real23 baseline")
    bundle = load(folder, "windows23")
    seen = set(prior.get("hashes", []))
    captures = []
    for clip in spec["clips"]:
        path = manifest.parent / clip["path"]
        if path.stat().st_size > 32 * 1024 * 1024:
            raise ValueError("Use short clips under 32 MiB")
        sha = digest(path)
        if sha in seen or clip["label"] not in (*KINDS, "normal"):
            raise ValueError("Repeated recording or invalid label")
        seen.add(sha)
        rows = []
        stats = validate_capture(path, "unknown", rows.append)
        pair = [
            r
            for r in rows
            if r["proto"] == "TCP"
            and (r["src"], r["dst"]) == (clip["src"], clip["dst"])
        ]
        if len(pair) > 5000:
            raise ValueError("Too many pair windows")
        captures.append((clip["label"], pair, stats))

    def score(n):
        clips = []
        for label, rows, stats in captures:
            trace, changes = investigate(rows, bundle, n)
            clips.append(
                {
                    "label": label,
                    "capture": stats,
                    "pair_windows": len(rows),
                    "projection_changes": changes,
                    "trace": trace,
                }
            )
        return {"ssh_min": n, "clips": clips, "totals": summarize(clips)}

    # Only the repeated SSH connection threshold may change on development.
    trials = [score(prior["ssh_min"])] if frozen else [score(6)]
    if not frozen and all(
        any(label == k and rows for label, rows, _ in captures)
        for k in ("ssh", "normal")
    ):
        trials.extend(score(n) for n in (4, 8))

    def error(run):
        a = run["totals"]["ssh"]
        return a["missed"] + a["false_alerts"]

    result = min(trials, key=error)
    result.update(
        session=session,
        policy=policy,
        stage="test" if frozen else "development",
        model=signature,
        hashes=sorted(seen),
        ssh_trials={r["ssh_min"]: error(r) for r in trials},
    )
    with out.open("x") as file:
        json.dump(result, file, indent=2, allow_nan=False)
    print(json.dumps(result["totals"]))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest", type=Path)
    p.add_argument("folder", type=Path)
    p.add_argument("out", type=Path)
    p.add_argument("--frozen", type=Path)
    audit(**vars(p.parse_args()))
