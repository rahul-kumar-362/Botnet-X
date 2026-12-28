"""Local v0.9 behavior and aggregate validation. No real adapters or private flows."""

from pathlib import Path
import json
import unittest
from unittest.mock import Mock
import dpkt
import numpy as np
import pandas as pd
import capture
from core.pipeline import Pipeline
from core.session08 import summary
from core.review_desk import group
from core.live import CAPTURE_POLICY
from lab09.protocol import partitions, assess, train_protocol

ROOT = Path(__file__).resolve().parents[1]


def flow(i=0, **change):
    r = dict(
        policy=CAPTURE_POLICY,
        identity=dict(address="192.0.2.1", lookup="matched", app="client.exe"),
        src="192.0.2.1",
        dst=f"198.51.100.{i + 1}",
        port=443,
        proto="TCP",
        ts=1000,
        collector="scapy",
        model="pilot",
        model_mode="shadow",
        shadow_status="unknown_suspect",
        prediction_set=[],
        alert=False,
        capture_state="unanswered",
        reverse_packets=0,
        bytes=0,
    )
    r.update(change)
    return r


def desk(*entries):
    rows = [(i + 1, r, r.get("review")) for i, r in enumerate(entries)]
    d = group(rows, [], 2000)
    ids = [i for l in d["lanes"] for b in l["bundles"] for i in b]
    assert sorted(ids) == list(range(len(d["groups"])))
    assert sum(l["rows"] for l in d["lanes"]) == len(rows)
    return d


class Patterns(unittest.TestCase):
    def test_retry_burst_preserves_every_row(self):
        rows = [flow(i, ts=1490 + j) for i in range(8) for j in range(125)]
        d = desk(*rows)
        self.assertEqual(len(d["groups"]), 8)
        self.assertEqual(len(d["lanes"][0]["bundles"]), 1)
        self.assertEqual(d["lanes"][0]["name"], "retries")
        self.assertEqual(d["lanes"][0]["unfamiliar"], 1000)
        self.assertEqual(len({m[0] for g in d["groups"] for m in g["members"]}), 1000)

    def test_priority_and_separation(self):
        changes = [
            dict(alert=True),
            dict(capture_gap=True),
            dict(review="threat"),
            dict(shadow_error=True),
            dict(shadow_status="known", prediction_set=["Bot"]),
        ]
        d = desk(*[flow(i, **kw) for i, kw in enumerate(changes) for j in range(5)])
        self.assertEqual(
            [l["name"] for l in d["lanes"]],
            ["alert", "threat", "gap", "suggestion", "error"],
        )
        self.assertEqual(d["totals"]["alerts"], 5)

    def test_merge_boundaries(self):
        for kw in [
            dict(ts=1301),
            dict(model="else"),
            dict(review="expected"),
            dict(port=444),
            dict(identity=None),
            dict(dst="203.0.113.1"),
            dict(src="192.0.2.9"),
            dict(identity=dict(address="192.0.2.1", app="other.exe", lookup="matched")),
            dict(reverse_packets=1),
            dict(bytes=2),
            dict(shadow_status="known", prediction_set=["BENIGN"]),
        ]:
            with self.subTest(kw=kw):
                self.assertEqual(
                    len(desk(*([flow(0), flow(1, **kw)] * 3))["lanes"][0]["bundles"]), 2
                )
        d = desk(*([flow(0), flow(1, ts=1300), flow(2, ts=1600)] * 3))
        self.assertEqual(len(d["lanes"][0]["bundles"]), 2)

    def test_later_reply_respects_time_and_identity(self):
        a = flow()
        b = flow(capture_state="responded", ts=1100, reverse_packets=1)
        self.assertEqual(desk(b, a)["lanes"][0]["name"], "later")
        for row in [dict(b, ts=1000), dict(b, dst="192.0.2.8"), dict(b, ts=999)]:
            self.assertNotIn("later", [l["name"] for l in desk(a, row)["lanes"]])

    def test_direction(self):
        for counts, kind in [
            ([0], "one_way"),
            ([2], "reverse"),
            ([0, 1], "mixed"),
            ([0, None], "unknown"),
        ]:
            d = desk(
                *(
                    flow(proto="UDP", capture_state="datagram", reverse_packets=n)
                    for n in counts
                )
            )
            self.assertEqual(d["lanes"][0]["name"], kind)

    def test_empty(self):
        self.assertEqual(desk()["lanes"], [])


class Frames(unittest.TestCase):
    def setUp(self):
        self.w = Pipeline(Mock(), Mock(), lambda: None)

    def decode(self, ip):
        return capture.decode(
            10, bytes(dpkt.ethernet.Ethernet(data=ip)), self.w.rejected
        )

    def test_exclusions_and_gap(self):
        ip = dpkt.ip.IP(p=6, data=dpkt.tcp.TCP(data=b"hello"))
        self.assertEqual(self.decode(ip).length, 5)
        raw = bytes(dpkt.ethernet.Ethernet(data=ip))
        self.assertIsNone(capture.decode(10, raw[:-2], self.w.rejected))
        self.assertIsNone(capture.decode(10, b"short", self.w.rejected))
        self.assertIsNone(capture.decode(float("nan"), raw, self.w.rejected))
        ip.mf = 1
        self.assertIsNone(self.decode(ip))
        ip.mf = 0
        ip.offset = 1
        self.assertIsNone(self.decode(ip))
        self.w.submit({})
        self.assertTrue(self.w.rows.get_nowait()["capture_gap"])
        self.assertEqual(self.w.fragments, 2)
        self.assertEqual(self.w.incomplete_frames, 3)
        self.assertIn("fragments", summary(self.w)["issues"])
        self.assertEqual(self.w.snapshot().packet_drops, 0)

    def test_ipv6_reported_separately(self):
        ip = dpkt.ip6.IP6(nxt=17, plen=8, data=dpkt.udp.UDP())
        self.assertIsNone(self.decode(ip))
        self.assertEqual(self.w.snapshot().ipv6_seen, 1)
        self.w.submit({})
        self.assertNotIn("capture_gap", self.w.rows.get_nowait())

    def test_udp_bad_length(self):
        self.assertIsNone(
            self.decode(dpkt.ip.IP(p=17, data=dpkt.udp.UDP(ulen=52, data=b"hello")))
        )
        self.assertEqual(self.w.incomplete_frames, 1)
        self.assertEqual(
            self.decode(
                dpkt.ip.IP(p=17, data=dpkt.udp.UDP(ulen=13, data=b"hello"))
            ).length,
            5,
        )

    def test_tcp_bad_offset(self):
        tcp = dpkt.tcp.TCP()
        tcp.off = 1
        self.assertIsNone(self.decode(dpkt.ip.IP(p=6, data=tcp)))


class Protocol(unittest.TestCase):
    def test_excluded_calibration_and_no_fit(self):
        d = pd.DataFrame(dict(id=np.arange(50), target=np.zeros(50), source="A"))
        a, b = partitions(d)
        self.assertFalse(set(a.id) & set(b.id))
        meta, m = train_protocol(d)
        self.assertIsNone(m)
        self.assertIsNone(assess(m, meta["cutoff"], d)["detected"])

    def test_research_control(self):
        report = json.loads((ROOT / "lab09/results.json").read_text())
        old = json.loads((ROOT / "lab08/transfer.json").read_text())
        self.assertEqual(report["format"], "bx09-protocol-v1")
        self.assertEqual(set(report["results"]), set(old["results"]))
        for name, arms in report["results"].items():
            self.assertEqual(set(arms), {"TCP", "UDP"})
            for proto, r in arms.items():
                self.assertNotIn(name, r["fit"]["controls"])
                self.assertGreater(r["fit"]["positives"], 0)
                for view in ("unique", "observations"):
                    v = r[view]
                    self.assertEqual(
                        v["pooled"], old["results"][name]["pooled"][view][proto]
                    )
                    for key in ("positive", "negative"):
                        self.assertEqual(v["pooled"][key], v["protocol"][key])
                    self.assertTrue(
                        0 <= v["protocol"]["false_alarms"] <= v["protocol"]["negative"]
                    )
                    self.assertTrue(
                        0 <= v["protocol"]["detected"] <= v["protocol"]["positive"]
                    )


class Preflight(unittest.TestCase):
    def test_isolated_startup(self):
        from scripts.check09 import exercise
        from unittest.mock import patch
        from collections import OrderedDict

        with (
            patch.object(capture, "flows", OrderedDict()),
            patch.object(capture, "buffered", 0),
            patch.object(
                capture, "send", side_effect=AssertionError("network disabled")
            ),
        ):
            exercise()
            exercise()
            self.assertEqual(len(capture.flows), 0)
            self.assertEqual(capture.buffered, 0)

    def test_reject_existing_capture(self):
        from scripts.check09 import exercise
        from unittest.mock import patch

        with patch.object(capture, "pipeline", object()):
            with self.assertRaisesRegex(RuntimeError, "fresh process"):
                exercise()
