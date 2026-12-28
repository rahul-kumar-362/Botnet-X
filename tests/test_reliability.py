"""No network adapter required. Exercise loss, ordering, model isolation and holdout."""

import io
import json
import signal
import tempfile
import time
import unittest
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, patch

import dpkt
import httpx
import numpy as np
import pandas as pd
from fastapi.testclient import TestClient
from pydantic import ValidationError
from test_live_policy import observation, packet

import capture
from core.compat import first_packet_features
from core.detector import Detector, Flow
from core.pipeline import HealthStore, Pipeline
from core.schema import FEATURES
from eval.reliability import diagnostics, holdout_frames, read_sample
from service import ROLES, create_app


def header(ts, flags=2, data=b"", port=50000):
    raw = packet("192.0.2.1", "198.51.100.9", port, 443, flags, data)
    return capture.decode(ts, raw)


def gate(unknown):
    return dict(
        status="unknown_attack" if unknown else "known",
        proba=np.array([0.99, 0.01]),
        ood_pval=0.001 if unknown else 0.5,
        ood_triggered=unknown,
        set_classes=["BENIGN"],
    )


BUNDLE = dict(
    features=FEATURES,
    class_names=["BENIGN", "Bot"],
    report={"source": "CIC-IDS-2017", "id": "test"},
)


class QueueTests(unittest.TestCase):
    def setUp(self):
        capture.flows.clear()
        self.addCleanup(capture.flows.clear)

    def test_nonblocking_saturation_and_order(self):
        waiting, release = Event(), Event()
        received, health = [], []

        def slow(row):
            waiting.set()
            release.wait(3)
            received.append(row)

        w = Pipeline(slow, health.append, lambda: None, packet_cap=2, flow_cap=2)
        w.begin()
        try:
            w.submit(dict(i=0))
            self.assertTrue(waiting.wait(2))
            for i in range(100):
                w.accept(header(i, data=b"private payload"))
            self.assertEqual(w.packet_drops, 98)
            item = w.take()
            self.assertNotIn(b"private payload", item)
            self.assertEqual(item.length, 15)
            self.assertEqual(w.take().ts, 1)
            for i in range(1, 5):
                w.submit(dict(i=i))
            self.assertEqual(w.flow_drops, 2)
        finally:
            release.set()
            w.finish()
        self.assertEqual([r["i"] for r in received], [0, 1, 2])
        self.assertTrue(received[1]["capture_gap"])
        self.assertEqual(health[-1]["phase"], "stopped")
        self.assertEqual(health[-1]["delivered"], 3)
        self.assertFalse(w.sender.is_alive() or w.reporter.is_alive())

    def test_failure_accounting_and_diagnostic_privacy(self):
        samples, health = io.StringIO(), []
        w = Pipeline(
            Mock(side_effect=OSError("offline")),
            health.append,
            lambda: capture.diagnostic_count,
        )
        with (
            patch.object(capture, "pipeline", w),
            patch.object(capture, "diagnostic_writer", samples),
            patch.object(capture, "diagnostic_count", 0),
        ):
            w.begin()
            capture.process(header(100))
            capture.process(header(102, 24, b"private bytes"))
            capture.flush(True)
            with self.assertRaisesRegex(RuntimeError, "delivery failed"):
                w.finish()
        self.assertEqual(health[-1]["phase"], "failed")
        self.assertEqual(health[-1]["unconfirmed"], 1)
        self.assertEqual(health[-1]["diagnostics"], 1)
        result = json.loads(samples.getvalue())
        self.assertEqual(result["first_flags"], 2)
        self.assertEqual(result["features"]["psh_cnt"], 1)
        self.assertEqual(
            set(result), {"features", "proto", "capture_state", "first_flags"}
        )
        for value in ["private bytes", "192.0.2.1", "198.51.100.9"]:
            self.assertNotIn(value, samples.getvalue())

    def test_write_failure_does_not_halt_monitoring(self):
        writer = Mock()
        writer.write.side_effect = OSError("disk full")
        w = Pipeline(Mock(), Mock(), lambda: capture.diagnostic_count)
        with (
            patch.object(capture, "pipeline", w),
            patch.object(capture, "diagnostic_writer", writer),
            patch.object(capture, "diagnostic_count", 0),
        ):
            for i in range(2):
                capture.process(header(i + 100))
                capture.flush(True)
            self.assertTrue(w.snapshot().diagnostic_error)
            self.assertEqual(w.snapshot().diagnostics, 0)
            self.assertEqual(w.rows.qsize(), 2)
            self.assertEqual(writer.write.call_count, 1)

    def test_progress_and_limit_do_not_stop_delivery(self):
        w = Pipeline(Mock(), Mock(), lambda: capture.diagnostic_count)
        with (
            patch.object(capture, "pipeline", w),
            patch.object(capture, "diagnostic_writer", io.StringIO()) as writer,
            patch.object(capture, "diagnostic_count", 1999),
        ):
            for i in range(2):
                capture.process(header(i + 100))
                capture.flush(True)
            self.assertEqual(len(writer.getvalue().splitlines()), 1)
            self.assertEqual(w.snapshot().diagnostics, 2000)
            self.assertEqual(w.rows.qsize(), 2)

    def test_cutoff_and_idle_are_different(self):
        w = Pipeline(Mock(), Mock(), lambda: None)
        with (
            patch.object(capture, "pipeline", w),
            patch.object(capture, "MAX_BUFFERED_PACKETS", 2),
        ):
            for n in range(3):
                capture.process(header(100 + n, port=50000 + n))
            self.assertEqual(capture.buffered, 2)
            self.assertEqual(w.early_flushes, 1)
            self.assertEqual(w.rows.get_nowait()["capture_state"], "partial")
            capture.flush(now=105)
            self.assertTrue(w.rows.empty())
            capture.flush(now=108)
            self.assertEqual(w.rows.get_nowait()["capture_state"], "unanswered")
            self.assertEqual(capture.buffered, 0)

    def test_shutdown_drains_both_stages(self):
        class FakeSniffer:
            def __init__(self, **kwargs):
                self.kwargs = kwargs
                self.running = False
                self.thread = SimpleNamespace(is_alive=lambda: self.running)

            def start(self):
                self.running = True
                self.kwargs["started_callback"]()
                for i in range(20):
                    raw = packet(
                        "192.0.2.1", "198.51.100.9", 50000 + i, 443, dpkt.tcp.TH_SYN
                    )
                    self.kwargs["prn"](SimpleNamespace(time=time.time(), original=raw))
                signal.getsignal(signal.SIGINT)(None, None)

            def stop(self, join):
                self.running = False

            def join(self, timeout):
                pass

        saved = []
        client = Mock()
        with (
            patch.dict(
                "sys.modules", {"scapy.all": SimpleNamespace(AsyncSniffer=FakeSniffer)}
            ),
            patch.object(capture, "send", saved.append),
        ):
            with tempfile.TemporaryDirectory() as folder:
                capture.live_capture("memory", client, report_dir=Path(folder))
                report = json.loads(
                    next(Path(folder).glob("v08-health*.json")).read_text()
                )
                self.assertEqual(report["delivery"], "ok")
                self.assertEqual(report["counters"]["delivered"], 20)
        self.assertEqual(len(saved), 20)
        self.assertTrue(all(r["capture_state"] == "partial" for r in saved))
        self.assertEqual(client.post.call_args.kwargs["json"]["phase"], "stopped")
        self.assertFalse(capture.flows)
        self.assertIsNone(capture.pipeline)

    def test_retry_reuses_uid(self):
        requests = []

        def post(request):
            requests.append(json.loads(request.content))
            if len(requests) == 1:
                raise httpx.ReadTimeout("late")
            return httpx.Response(200)

        with (
            httpx.Client(transport=httpx.MockTransport(post)) as client,
            patch.object(capture, "client", client, create=True),
            patch.object(capture, "mode", "live", create=True),
            patch("capture.time.sleep"),
        ):
            capture.send({"test": 1})
        self.assertEqual(len(requests), 2)
        self.assertEqual(requests[0]["uid"], requests[1]["uid"])


class EvidenceTests(unittest.TestCase):
    def test_delayed_failure_cannot_replace_later_reply(self):
        detector = Detector(live=True)
        for n in range(1, 10):
            detector.score(observation(n, dst=f"198.51.100.{n}", state="unanswered"))
        detector.score(observation(20, dst="198.51.100.10"))
        late = detector.score(observation(10, dst="198.51.100.10", state="unanswered"))
        self.assertFalse(late["alert"])
        event = detector.score(observation(21, dst="198.51.100.11", state="refused"))
        self.assertEqual(
            event["signals"]["host_fanout"],
            dict(unique=11, unanswered=9, refused=1, responded=1),
        )
        self.assertEqual(event["title"], "Host fan-out")

    def test_late_live_row_does_not_clear_recent_history(self):
        detector = Detector(live=True)
        for n in range(1, 10):
            detector.score(
                observation(100 + n, dst=f"198.51.100.{n}", state="unanswered")
            )
        old = detector.score(observation(1, dst="198.51.100.20", state="unanswered"))
        self.assertFalse(old["alert"])
        event = detector.score(observation(110, dst="198.51.100.10", state="refused"))
        self.assertEqual(event["signals"]["host_fanout"]["unique"], 10)

    def test_periodic_is_context_only(self):
        detector = Detector(live=True)
        for t in (0, 10, 20, 30):
            event = detector.score(observation(t))
        self.assertFalse(event["alert"])
        self.assertEqual(event["signals"]["periodic"], dict(interval=10, samples=4))

    def test_first_flags_do_not_change_rule_inputs(self):
        raw = observation(1, state="unanswered").model_dump()
        raw["features"].update(syn_cnt=240, fwd_pkts=240, pkt_rate=240)
        flow = Flow(**dict(raw, first_flags=2, capture_gap=True))
        with (
            patch(
                "core.detector.model.gate", return_value=[gate(True), gate(False)]
            ) as score,
            patch("core.detector.model.explain", return_value=(0, {})) as explain,
        ):
            result = Detector(BUNDLE, live=True).score(flow)
        self.assertEqual(score.call_args.args[1].syn_cnt.tolist(), [240, 1])
        self.assertEqual(explain.call_args.args[1].syn_cnt.tolist(), [240])
        self.assertEqual(result["title"], "Observed flow")
        self.assertFalse(
            result["alert"]
        )  # Known capture loss invalidates missing-reply inference.
        self.assertEqual(result["first_packet_assessment"], "benign")
        self.assertTrue(result["outside_reference"])
        self.assertTrue(result["capture_gap"])
        self.assertEqual(flow.features["syn_cnt"], 240)

    def test_bad_masks(self):
        raw = observation(0).model_dump()
        for mask in [-1, 64, True, 1, 4]:
            with self.assertRaises(ValidationError):
                Flow(**dict(raw, first_flags=mask))
        udp = observation(0, state="datagram").model_dump()
        with self.assertRaises(ValidationError):
            Flow(**dict(udp, first_flags=0))
        self.assertEqual(first_packet_features(raw["features"], 2)["ack_cnt"], 0)

    def test_unlabelled_diagnostics_and_legacy_rows(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.jsonl"
            record = observation(1).model_dump(
                include={"features", "proto", "capture_state"}
            )
            path.write_text(json.dumps(record))
            with patch("eval.reliability.model.gate", return_value=[gate(True)]):
                self.assertIsNone(diagnostics(BUNDLE, read_sample(path))["paired_tcp"])
            path.write_text(json.dumps(dict(record, first_flags=2)))
            with patch(
                "eval.reliability.model.gate", side_effect=[[gate(True)], [gate(False)]]
            ):
                self.assertEqual(
                    diagnostics(BUNDLE, read_sample(path))["paired_tcp"][
                        "changed_categories"
                    ],
                    1,
                )
            for content in ["", "x" * 20000, json.dumps(dict(record, src="private"))]:
                path.write_text(content)
                with self.assertRaises(ValueError):
                    read_sample(path)

    def test_holdout_never_trains_on_friday(self):
        rows = []
        for i, day in enumerate(
            [
                "Monday",
                "Tuesday",
                "Wednesday",
                "Thursday",
                "Friday",
                "Friday",
                "Friday",
                "Friday",
            ]
        ):
            row = dict.fromkeys(FEATURES, i if i != 4 else 0)
            row.update(
                SourceFile=day
                + "-WorkingHours-"
                + ("Morning." if i != 7 else "Afternoon."),
                Label="Bot" if i == 6 else "BENIGN",
            )
            rows.append(row)
        pool, test, removed = holdout_frames(pd.DataFrame(rows))
        self.assertEqual(removed, 1)
        self.assertEqual(test.index.tolist(), [5, 6])
        self.assertEqual(pool.index.tolist(), [0, 1, 2, 3])

    def test_heartbeat_expiry(self):
        store = HealthStore()
        with patch("core.pipeline.time.monotonic", return_value=10):
            w = Pipeline(Mock(), Mock(), lambda: None)
            store.update(w.snapshot())
        with patch("core.pipeline.time.monotonic", return_value=31):
            self.assertTrue(store.snapshot()["stale"])
        w.phase = "stopped"
        store.update(w.snapshot())
        self.assertFalse(store.snapshot()["stale"])

    def test_api_roles_and_scope(self):
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("service.active_bundle", return_value=None),
        ):
            app = create_app(
                "sqlite:///" + str(Path(tmp) / "test.db"), {r: r * 12 for r in ROLES}
            )

            def auth(role):
                return {"Authorization": "Bearer " + role * 12}

            w = Pipeline(Mock(), Mock(), lambda: 100)
            payload = w.snapshot().model_dump()
            with TestClient(app) as client:
                path = "/api/collector/health"

                def post(data, role="sensor"):
                    return client.post(path, headers=auth(role), json=data).status_code

                for role in ("viewer", "analyst", "admin"):
                    self.assertEqual(post(payload, role), 403)
                for bad in (
                    dict(packets=-1),
                    dict(phase="ok"),
                    dict(app="extra"),
                    dict(flow_drops=True),
                ):
                    self.assertEqual(post(dict(payload, **bad)), 422)
                self.assertEqual(post(payload), 200)
                self.assertIsNone(
                    client.get("/api/overview/replay", headers=auth("viewer")).json()[
                        "collector"
                    ]
                )
                latest = client.get(
                    "/api/overview/live", headers=auth("viewer")
                ).json()["collector"]
                self.assertEqual(latest["diagnostics"], 100)
                self.assertNotIn("session", latest)
            app.state.store.db.dispose()
