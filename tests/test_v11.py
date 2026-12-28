"""Actual capture -> feature -> policy test with entirely synthetic packet records."""

import unittest
from unittest.mock import patch
import capture
from core.detector import Detector, Flow
from test_live_policy import observation
from lab11.replay import evaluate


def udp(i, dst=None, port=7777, reply=False, gap=False):
    row = observation(
        i, dst=dst or f"198.51.100.{i % 250 + 1}", port=port, state="datagram"
    )
    row.features["bwd_pkts"] = int(reply)
    row.capture_gap = gap
    return row


class BehaviourTests(unittest.TestCase):
    def test_udp_fanout_and_sweep(self):
        d = Detector(live=True)
        for i in range(19):
            self.assertFalse(d.score(udp(i))["alert"])
        self.assertEqual(d.score(udp(19))["title"], "UDP host fan-out")
        d = Detector(live=True)
        for i in range(24):
            r = d.score(udp(i, dst="198.51.100.1", port=1000 + i))
        self.assertEqual(r["title"], "UDP port sweep")

    def test_retries_mixed_replies_and_protocol_isolation(self):
        for kind in ("same", "replied", "mixed", "multicast"):
            d = Detector(live=True)
            for i in range(35):
                r = udp(
                    i,
                    dst="198.51.100.1"
                    if kind == "same"
                    else f"239.1.1.{i + 1}"
                    if kind == "multicast"
                    else None,
                    reply=kind == "replied" or kind == "mixed" and i % 2 == 0,
                )
                self.assertFalse(d.score(r)["alert"], kind)
        d = Detector(live=True)
        for i in range(9):
            self.assertFalse(
                d.score(
                    observation(
                        i, dst=f"198.51.100.{i + 1}", port=7777, state="unanswered"
                    )
                )["alert"]
            )
        for i in range(9, 19):
            self.assertFalse(d.score(udp(i))["alert"])

    def test_gap_and_later_reply(self):
        d = Detector(live=True)
        for i in range(19):
            d.score(udp(i))
        self.assertFalse(d.score(udp(19, gap=True))["alert"])
        self.assertFalse(d.score(udp(20))["alert"])
        d = Detector(live=True)
        for i in range(19):
            d.score(udp(i))
        for i in range(10):
            d.score(udp(20 + i, dst=f"198.51.100.{i + 1}", reply=True))
        self.assertFalse(d.score(udp(31))["alert"])

    def test_actual_udp_capture(self):
        findings = []
        d = Detector(live=True)

        def close(row, end="partial"):
            findings.append(
                d.score(
                    Flow(
                        uid=str(len(findings)).zfill(20), **capture.summarize(row, end)
                    )
                )
            )

        try:
            with patch.object(capture, "emit", close):
                for i in range(20):
                    capture.process(
                        capture.Header(
                            1700000000 + i,
                            "192.0.2.1",
                            f"198.51.100.{i + 1}",
                            53000 + i,
                            7777,
                            False,
                            0,
                            0,
                            24,
                        )
                    )
                capture.flush(True)
            self.assertEqual(len(findings), 20)
            self.assertFalse(any(f["alert"] for f in findings[:-1]))
            self.assertEqual(findings[-1]["title"], "UDP host fan-out")
        finally:
            capture.flows.clear()

    def test_shared_offline_rule(self):
        rows = [
            (
                i,
                "192.0.2.1",
                f"198.51.100.{i + 1}",
                7777,
                1,
                0,
                "UDP",
                "datagram",
                False,
                1,
            )
            for i in range(20)
        ]
        r = evaluate(rows)
        self.assertEqual(r["UDP_positive_flagged"], 1)
        self.assertEqual(r["positive_host_minutes_with_flagged_positive"], 1)

    def test_udp_ipv6_is_not_scored_as_ipv4(self):
        d = Detector(live=True)
        self.assertFalse(d.score(udp(1, dst="2001:db8::1"))["alert"])

    def test_rule_only_review(self):
        import tempfile, time
        from core.store import Store
        from core.review_desk import desk, observation as detail

        with tempfile.TemporaryDirectory() as folder:
            store = Store("sqlite:///" + folder + "/store.db")
            try:
                row = udp(1)
                row.ts = time.time() - 1
                hit = store.ingest(
                    "live", row, Detector(live=True, watch={str(row.dst)})
                )
                self.assertTrue(detail(store.db, hit["id"], row.ts)["reviewable"])
                store.review(row.uid, "expected", 0, "analyst")
                self.assertEqual(
                    desk(store.db)["rule_reviews"]["expected"],
                    {"total": 1, "alerts": 1},
                )
                self.assertEqual(
                    detail(store.db, hit["id"], row.ts)["review"]["label"], "expected"
                )
            finally:
                store.db.dispose()

    def test_native_pcap_report_and_duplicate_rejection(self):
        import dpkt, tempfile, json
        from pathlib import Path
        from socket import inet_aton
        from lab11.native import run

        with tempfile.TemporaryDirectory() as temp:
            p = Path(temp)
            for name, n in (("expected", 10), ("threat", 25)):
                with (p / (name + ".pcap")).open("wb") as f:
                    writer = dpkt.pcap.Writer(f)
                    for i in range(n):
                        src = inet_aton("192.0.2.1")
                        dst = inet_aton(f"198.51.100.{i + 1}")
                        u = dpkt.udp.UDP(sport=50000 + i, dport=7777, ulen=9, data=b"x")
                        frame = dpkt.ethernet.Ethernet(
                            data=dpkt.ip.IP(p=17, src=src, dst=dst, data=u)
                        )
                        writer.writepkt(bytes(frame), ts=1700000000 + i)
                    writer.close()
            manifest = p / "manifest.json"
            entries = [dict(path=x + ".pcap", label=x) for x in ("expected", "threat")]
            manifest.write_text(json.dumps(entries))
            r = run(manifest)
            self.assertEqual(r["totals"]["expected"].get("alerts", 0), 0)
            self.assertEqual(r["totals"]["threat"]["alerts"], 6)
            self.assertNotIn("198.51.100", json.dumps(r))
            self.assertNotIn(str(p), json.dumps(r))
            manifest.write_text(json.dumps(entries + [entries[0]]))
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                run(manifest)

    def test_udp_history_transaction_rollback_and_isolation(self):
        from tempfile import TemporaryDirectory
        from sqlalchemy import event
        from core.store import Store

        with TemporaryDirectory() as folder:
            s = Store("sqlite:///" + folder + "/db")
            try:
                d = Detector(live=True)
                for i in range(9):
                    s.ingest(
                        "live",
                        observation(i, dst=f"198.51.100.{i + 1}", state="unanswered"),
                        d,
                    )
                for i in range(1025):
                    # Many UDP windows at the same capture time cannot evict TCP entries.
                    row = udp(10000 + i, dst="198.51.100.1")
                    row.ts = 1700000010
                    d.score(row)
                self.assertEqual(len(d.capture_tracker.hist["192.0.2.1"]), 9)
                n = len(d.capture_tracker.udp_hist["192.0.2.1"])

                def fail(conn, cursor, statement, *args):
                    if statement.lower().startswith("insert into flows"):
                        raise RuntimeError("fault")

                event.listen(s.db, "before_cursor_execute", fail)
                row = udp(20, gap=True)
                row.ts = 1700000020
                with self.assertRaisesRegex(RuntimeError, "fault"):
                    s.ingest("live", row, d)
                self.assertEqual(len(d.capture_tracker.udp_hist["192.0.2.1"]), n)
                self.assertEqual(len(d.capture_tracker.hist["192.0.2.1"]), 9)
            finally:
                s.db.dispose()

    def test_native_model_split_guard(self):
        from lab11.native_train import evaluate

        parts = {
            k: [((1, 2, 3), 0), ((1, 2, 3), 1)] for k in ("fit", "calibration", "test")
        }
        r = evaluate(parts, {k: [2, 2] for k in parts})
        self.assertIn("insufficient", r["status"])
        self.assertEqual(r["data"]["test"]["earlier_split_matches"], 2)
        self.assertFalse(r["deployment"])

    def test_native_baseline_evaluates_separate_capture_inputs(self):
        from lab11.native_train import evaluate

        parts = {}
        for i, split in enumerate(("fit", "calibration", "test")):
            parts[split] = [
                ((float(i), float(j), float(k)), k) for k in (0, 1) for j in range(150)
            ]
        r = evaluate(parts, {k: [2, 2] for k in parts})
        self.assertEqual(r["test"]["positives"], 150)
        self.assertEqual(r["test"]["negatives"], 150)
        self.assertFalse(r["deployment"])
