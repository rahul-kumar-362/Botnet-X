"""Timing, diagnostic privacy and integration tests using offline records only."""

import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import pandas as pd
from fastapi.testclient import TestClient
from pydantic import ValidationError
from test_live_policy import observation
from test_reliability import BUNDLE, gate

from core.compat import cause, sample_spreads
from core.detector import Detector, Flow
from core.pipeline import Pipeline
from core.rhythm import RhythmTracker
from core.schema import FEATURES
from eval.iot23 import FIELDS, evaluate
from eval.novelty import experiment
from scripts.diagnostics import candidates, summarize
from service import ROLES, create_app


def live(t, state="responded", app="sync.exe", **updates):
    row = observation(t, state=state).model_dump(mode="json")
    row["identity"] = dict(
        address=row["src"],
        gateway="192.0.2.254",
        platform="Windows",
        lookup="matched",
        app=app,
    )
    return Flow(**dict(row, **updates))


class BehaviorTests(unittest.TestCase):
    def test_connection_start_order_and_expiry(self):
        tracker = RhythmTracker()
        detector = Detector(live=True)
        for i in (0, 30, 60, 90, 120, 150, 210, 180):
            row = live(i)
            self.assertFalse(detector.score(row)["alert"])
            result = tracker.capture(row)
        self.assertEqual(result["gaps"], [30] * 7)
        self.assertEqual(result["similar"], 8)
        self.assertEqual(tracker.snapshot(row.ts + 31)["periodic"], 1)
        self.assertEqual(tracker.snapshot(row.ts + 1800)["count"], 0)

    def test_filter_and_gap(self):
        tracker = RhythmTracker()
        for i in range(8):
            for s in ("partial", "datagram"):
                tracker.capture(live(30 * i, s, identity=None))
            tracker.capture(live(30 * i, identity=None))
            tracker.capture(live(30 * i, dst="192.0.2.254"))
            tracker.capture(live(30 * i, app=f"app{i}.exe"))
            empty = live(30 * i)
            empty.features["bwd_bytes"] = 0
            tracker.capture(empty)
        self.assertFalse(tracker.matches)
        for i in range(8):
            tracker.capture(live(300 + 30 * i))
        self.assertTrue(tracker.matches)
        tracker.capture(live(600, capture_gap=True))
        self.assertFalse(tracker.matches)
        self.assertTrue(tracker.gap)

    def test_variability_and_capacity(self):
        t = RhythmTracker(limit=2)
        for i in range(8):
            t.observe("alternate", i * 30, 50 if i % 2 else 2000)
            t.observe("irregular", i * 30 + 12 * (i % 2), 30)
        self.assertFalse(t.matches)
        for key in range(20):
            t.attempt(key, 500 + key, "responded", 10, 10)
        self.assertEqual(len(t.groups), 2)
        self.assertEqual(len(t.retries), 2)
        self.assertGreater(t.evictions, 0)

    def test_retries_data_and_late_reply(self):
        t = RhythmTracker()
        for i in (0, 5, 30, 35, 65, 70, 75):
            t.capture(live(i, "unanswered"))
        result = t.snapshot(1700000080)
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["rows"][0]["bursts"], 3)
        self.assertEqual(result["rows"][0]["unanswered"], 7)
        t.capture(live(80))
        self.assertTrue(t.snapshot(1700000080)["rows"][0]["later_reply"])
        t.capture(live(79, "unanswered"))
        self.assertTrue(t.snapshot(1700000080)["rows"][0]["later_reply"])
        t.capture(live(60))
        self.assertFalse(t.episodes)

    def test_no_evidence_on_single_burst_or_cross_app(self):
        t = RhythmTracker()
        for i in range(30):
            t.capture(live(i, "refused"))
        for i in range(6):
            t.capture(
                live(900 + i * 30, "unanswered", app="a.exe" if i % 2 else "b.exe")
            )
        self.assertFalse(t.episodes)

    def test_duplicate_session_and_api_separation(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("service.active_bundle", return_value=None),
        ):
            app = create_app(
                "sqlite:///" + str(Path(tmp) / "test.db"), {r: r * 12 for r in ROLES}
            )
            sensor = {"Authorization": "Bearer " + "sensor" * 12}
            reader = {"Authorization": "Bearer " + "analyst" * 12}
            report = Pipeline(Mock(), Mock(), lambda: 0).snapshot().model_dump()
            with TestClient(app) as client:

                def send(path, data):
                    response = client.post("/api/" + path, headers=sensor, json=data)
                    self.assertEqual(response.status_code, 200)
                    return response.json()

                def snapshot(src="live"):
                    return client.get("/api/overview/" + src, headers=reader).json()

                send("collector/health", report)
                for i in (0, 5, 30, 35, 65, 70, 75):
                    row = live(i, "unanswered", ts=time.time() - 80 + i).model_dump(
                        mode="json"
                    )
                    send("flows/live", row)
                    self.assertTrue(send("flows/live", row)["duplicate"])
                send("collector/health", report)
                result = snapshot()
                self.assertEqual(result["rhythms"]["failed"], 7)
                self.assertEqual(result["rhythms"]["count"], 1)
                self.assertFalse(result["incidents"])
                self.assertIsNone(snapshot("replay")["rhythms"])
                send("collector/health", dict(report, session="f" * 32))
                self.assertEqual(snapshot()["rhythms"]["count"], 0)
            app.state.store.db.dispose()


class DiagnosticTests(unittest.TestCase):
    def test_novelty_split_and_duplicates(self):
        rows = []

        def add(day, value, label="BENIGN", port=80):
            data = dict.fromkeys(FEATURES, 0.0)
            data.update(
                fwd_pkts=value,
                dst_port=port,
                Label=label,
                SourceFile=f"{day}-WorkingHours-Morning.csv",
            )
            rows.append(data)

        for name in ("Monday", "Tuesday", "Wednesday"):
            for n in range(1, 10):
                add(name, n)
        for n in range(1, 110):
            add("Thursday", n)
        add("Friday", 3)
        add("Friday", 4, port=443)
        add("Friday", 1000)
        add("Friday", 2000, "Bot")
        add("Friday", 2000, "Bot")
        result = experiment(pd.DataFrame(rows))
        self.assertEqual([result["fit_unique"], result["calibration_unique"]], [9, 100])
        self.assertEqual(result["full_feature_overlap_removed"], 1)
        self.assertEqual(result["additional_shape_overlap_removed"], 1)
        self.assertEqual(result["test"]["Bot"]["rows"], 2)
        self.assertEqual(result["unique_per_label"]["Bot"]["rows"], 1)

    def test_spreads_and_reasons(self):
        f = dict(observation(1).features, fwd_pkt_std=2, iat_std=3)
        adjusted = sample_spreads(f)
        self.assertAlmostEqual(adjusted["fwd_pkt_std"], 2 * 2**0.5)
        self.assertAlmostEqual(adjusted["iat_std"], 3 * 1.5**0.5)
        self.assertEqual(f["iat_std"], 3)
        self.assertEqual(cause(gate(True)), "outside")
        self.assertEqual(cause(dict(gate(True), set_classes=[])), "both")
        self.assertEqual(
            cause(dict(gate(True), set_classes=[], ood_triggered=False)), "empty"
        )

    def test_shadow_three_inputs(self):
        f = live(1, first_flags=2)
        f.features["fwd_pkt_std"] = 40
        with patch(
            "core.detector.model.gate",
            return_value=[gate(False), gate(True), gate(False)],
        ) as model:
            r = Detector(BUNDLE, live=True).score(f)
        self.assertEqual(len(model.call_args.args[1]), 3)
        self.assertEqual(r["first_packet_assessment"], "unfamiliar")
        self.assertEqual(r["spread_assessment"], "benign")
        self.assertFalse(r["alert"])

    def test_desktop_summary_and_filename_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            path = folder / "live-baseline-20261222-172000-123456.jsonl"
            path.touch()
            (folder / "access.json").write_text("secret")
            (folder / "live-baseline-01.jsonl").touch()
            self.assertEqual(candidates(folder), [path])
            with self.assertRaisesRegex(ValueError, "Empty"):
                summarize(path, BUNDLE)
            row = live(1, first_flags=2)
            path.write_text(
                row.model_dump_json(
                    include={"proto", "features", "capture_state", "first_flags"}
                )
                + "\n"
            )
            with (
                patch("eval.reliability.model.gate", return_value=[gate(True)]),
                patch("sys.stdout", new=io.StringIO()),
            ):
                report = summarize(path, BUNDLE).read_text()
            self.assertEqual(json.loads(report)["paired_tcp"]["full_counts"]["rows"], 1)
            for field in ("src", "dst", "features", "192.0.", "secret", "sync.exe"):
                self.assertNotIn(field, report)
            pipeline = Pipeline(Mock(), Mock(), lambda: 1)
            pipeline.diagnostic_file = path.name
            self.assertEqual(pipeline.snapshot().diagnostic_file, path.name)
            for bad in ("../access.json", "data/" + path.name, "x.jsonl"):
                pipeline.diagnostic_file = bad
                with self.assertRaises(ValidationError):
                    pipeline.snapshot()

    def test_external_labels_only_for_reporting(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "small.log"
            prefix = "#fields " + " ".join(FIELDS) + "\n"
            for label, key in (("Malicious C&C", "c2"), ("Benign -", "benign")):
                lines = [
                    f"{t + 1} uid{t} 192.0.2.1 123 198.51.100.1 443 tcp - - 0 0 S0 - - 0 S 1 60 0 0 - {label}"
                    for t in (70, 5, 0, 30, 35, 65)
                ]
                path.write_text(prefix + "\n".join(lines))
                result = evaluate(path)
                self.assertEqual(result["counts"][key]["retry"], 1)
                self.assertEqual(result["counts"][key]["matched_peer_services"], 1)
                self.assertNotIn("192.0.", json.dumps(result))
            with self.assertRaises(ValueError):
                evaluate(path, max_rows=1)
            path.write_text("#fields wrong\n")
            with self.assertRaises(ValueError):
                evaluate(path)
