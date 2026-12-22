"""Regression checks for the 0.5 offline diagnostics and local console."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import httpx
import numpy as np
import pandas as pd
from fastapi.testclient import TestClient
from test_patterns import live
from test_pipeline import auth, sample
from test_reliability import BUNDLE, gate

from core import model
from core.launcher import server_status, status_proof
from core.pipeline import Pipeline
from core.rehearsal import target
from core.rhythm import RhythmTracker, pattern
from core.schema import FEATURES
from core.synth import make_dataset
from eval.compatibility import GROUPS, transitions
from eval.family import FIELDS
from eval.family import test_family as holdout
from eval.reliability import diagnostics
from service import ROLES, create_app


class DiagnosticTests(unittest.TestCase):
    def test_both_directions_and_mixed_coverage(self):
        a, b = gate(True), gate(False)
        self.assertEqual(
            transitions([a, b], [b, a]),
            dict(
                still_unfamiliar=0,
                left_unfamiliar=1,
                became_unfamiliar=1,
                changed_categories=2,
            ),
        )
        rows = [
            live(1, first_flags=2),
            live(2, "unanswered", first_flags=2),
            live(3),
            live(4, "datagram", identity=None),
        ]
        with patch("eval.reliability.model.gate", side_effect=[[a, b, a, b], [b, a]]):
            counts = diagnostics(BUNDLE, rows)["paired_tcp"]
        self.assertEqual(counts["unpaired_tcp"], 1)
        self.assertEqual(
            counts["by_state"]["responded"]["flag_effect"]["left_unfamiliar"], 1
        )
        self.assertEqual(
            counts["by_state"]["unanswered"]["flag_effect"]["became_unfamiliar"], 1
        )
        self.assertNotIn("datagram", counts["by_state"])

    def test_probe_is_read_only_and_exhaustive(self):
        self.assertCountEqual([k for group in GROUPS.values() for k in group], FEATURES)
        X, y, names = make_dataset(50)
        bundle, _ = model.train(X, y, names)
        bundle["report"] = dict(id="fixture")
        r = live(1, first_flags=2)
        r.features["ack_cnt"] = 500
        raw = r.model_dump()
        before = model.ood_scores(bundle, X.iloc[:4])[0]
        result = diagnostics(bundle, [r])
        np.testing.assert_array_equal(before, model.ood_scores(bundle, X.iloc[:4])[0])
        self.assertEqual(raw, r.model_dump())
        group = result["sensitivity"]["full_counts"]["responded"]
        self.assertEqual(
            sum(group["largest_gap_when_outside"].values()), group["outside"]
        )
        self.assertEqual(set(group["substitutions"]), set(GROUPS))
        for private in [str(r.src), str(r.dst), "sync.exe", r.uid]:
            self.assertNotIn(private, json.dumps(result, allow_nan=False))

    def test_mirai_never_enters_training(self):
        def row(i, label):
            return dict(dict.fromkeys(FIELDS, i), label=label)

        a = pd.DataFrame(
            [
                row(1, "BenignTraffic"),
                row(2, "DDoS-TCP_Flood"),
                row(3, "Mirai-udpplain"),
            ]
        )
        b = pd.DataFrame(
            [
                row(1, "Mirai-udpplain"),
                row(3, "Mirai-udpplain"),
                row(4, "BenignTraffic"),
            ]
        )
        results = holdout(a, b)
        self.assertEqual(results["training_rows"], 2)
        self.assertEqual(results["exact_matches_removed"], 1)
        self.assertEqual(results["per_label"]["Mirai-udpplain"]["rows"], 1)

    def test_periods_and_later_payload(self):
        self.assertTrue(
            pattern([(t, 100) for t in (0, 30, 60, 120, 150, 180, 240, 270)])["spaced"]
        )
        self.assertIsNone(
            pattern([(t, 100) for t in (0, 30, 60, 120, 150, 180, 240, 286)])
        )
        t = RhythmTracker()
        key = ("a", "b", 443, None)
        for now in (0, 5, 30, 60, 90, 120):
            t.attempt(key, now, "unanswered")
        t.attempt(key, 140, "responded")
        self.assertTrue(t.episodes[key]["regular_bursts"])
        self.assertEqual(t.snapshot(141)["later_data"], 0)
        t.attempt(key, 145, "responded", 10, 50)
        self.assertEqual(t.snapshot(146)["later_data"], 1)
        t.attempt(key, 143, "responded", 5, 5)
        self.assertEqual(t.episodes[key]["data_at"], 143)
        t.attempt(key, 85, "responded")
        self.assertFalse(t.episodes)


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with patch("service.active_bundle", return_value=None):
            app = create_app(
                "sqlite:///" + str(Path(tmp.name) / "console.db"),
                {k: k * 12 for k in ROLES},
            )
        self.store = app.state.store
        self.addCleanup(self.store.db.dispose)
        self.client = TestClient(app)
        self.addCleanup(self.client.close)

    def put(self, i=0, dst="8.8.8.8", flag=True):
        r = sample(i)
        r.update(
            dst=dst,
            collector="scapy",
            capture_state="unanswered",
            identity=dict(
                address=r["src"], gateway="10.0.0.1", platform="Windows", lookup="off"
            ),
        )
        n = 301 if flag else 1
        r["features"].update(syn_cnt=n, fwd_pkts=n, fwd_bytes=0, pkt_rate=n)
        result = self.client.post("/api/flows/live", headers=auth("sensor"), json=r)
        self.assertEqual(result.status_code, 200)
        return result.json()["case_id"]

    def change(self, action, version, role="analyst"):
        return self.client.post(
            "/api/incidents/1",
            headers=auth(role),
            json=dict(version=version, action=action),
        ).status_code

    def test_restrict_and_preview(self):
        self.put()
        self.put(1, flag=False)
        before = self.store.timeline(1)["preview"]
        self.assertEqual(
            (before["matching"], before["unflagged"], before["unknown"]), (2, 1, 2)
        )
        self.assertEqual(self.change("Propose", 1), 200)
        self.put(2, "1.1.1.1")
        preview = self.store.timeline(1)["preview"]
        self.assertTrue(preview["changed"])
        self.assertEqual(preview["scope"], before["scope"])
        self.assertEqual(self.change("Approve", 3, "admin"), 409)
        self.assertEqual(self.change("Withdraw", 3), 200)
        self.assertIsNone(self.store.timeline(1)["preview"]["expires"])

    def test_lan_and_special_targets(self):
        self.put(dst="10.0.0.1")
        self.assertEqual(self.change("Propose", 1), 409)
        event = self.store.timeline(1)["events"][0]
        for addr in (
            "10.0.0.21",
            "127.0.0.1",
            "192.0.2.1",
            "255.255.255.255",
            "224.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "240.0.0.1",
        ):
            self.assertIsNone(target(dict(event, dst=addr)), addr)
        for field in (
            dict(capture_gap=True),
            dict(proto="UDP"),
            dict(capture_state="partial"),
            dict(identity={}),
            dict(collector="flow"),
        ):
            self.assertIsNone(target(dict(event, dst="8.8.8.8", **field)))

    def test_expired_plan_cannot_be_approved(self):
        self.put()
        self.assertEqual(self.change("Propose", 1), 200)
        end = self.store.timeline(1)["preview"]["expires"]
        with patch("core.store.time.time", return_value=end):
            self.assertEqual(self.change("Approve", 2, "admin"), 409)
            self.assertEqual(
                self.store.snapshot("live")["incidents"][0]["plan"], "None"
            )
            self.assertEqual(self.change("Resolved", 3), 200)
        self.assertEqual(
            sum(h["action"] == "Expired" for h in self.store.timeline(1)["history"]), 1
        )

    def test_approved_window_expires_without_a_scheduler(self):
        self.put()
        self.assertEqual(self.change("Propose", 1), 200)
        end = self.store.timeline(1)["preview"]["expires"]
        with patch("core.store.time.time", return_value=end - 1):
            self.assertEqual(self.change("Approve", 2, "admin"), 200)
            self.assertEqual(self.store.timeline(1)["preview"]["expires"], end + 899)
        with patch("core.store.time.time", return_value=end + 900):
            self.assertEqual(self.store.timeline(1)["history"][0]["action"], "Expired")

    def test_listener_authentication(self):
        nonce = "a" * 48

        def mock(request):
            self.assertNotIn("authorization", request.headers)
            reply = self.client.get(request.url.path)
            return httpx.Response(
                reply.status_code, stream=httpx.ByteStream(reply.content)
            )

        with httpx.Client(transport=httpx.MockTransport(mock)) as client:
            self.assertEqual(server_status(client, "sensor" * 12), "idle")
            self.assertIsNone(server_status(client, "another installation"))
            report = Pipeline(Mock(), Mock(), lambda: 0).snapshot().model_dump()
            for phase, expected in (
                ("running", "busy"),
                ("draining", "busy"),
                ("stopped", "idle"),
            ):
                self.client.post(
                    "/api/collector/health",
                    headers=auth("sensor"),
                    json=dict(report, phase=phase),
                )
                self.assertEqual(server_status(client, "sensor" * 12), expected)
        self.assertEqual(self.client.get("/launcher/foo").status_code, 400)
        self.assertNotEqual(
            status_proof("s", nonce, True), status_proof("s", nonce, False)
        )
