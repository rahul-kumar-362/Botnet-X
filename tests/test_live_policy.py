"""Offline regression tests; all packet records are constructed in memory."""
import tempfile
import unittest
from pathlib import Path
from socket import inet_aton
from unittest.mock import patch

import dpkt
import numpy as np

import capture
from core.detector import Detector, Flow
from core.schema import FEATURES
from core.store import Store, cases
from sqlalchemy import update


def observation(index, *, dst="198.51.100.1", port=443, state="responded"):
    features = dict.fromkeys(FEATURES, 0.0)
    features.update(dst_port=port, duration=1, fwd_pkts=2, pkt_rate=2)
    if state == "responded":
        features.update(bwd_pkts=2, syn_cnt=2, ack_cnt=2, fwd_bytes=300, bwd_bytes=800)
    elif state == "unanswered":
        features.update(fwd_pkts=1, syn_cnt=1)
    elif state == "refused":
        features.update(fwd_pkts=1, bwd_pkts=1, syn_cnt=1, rst_cnt=1, ack_cnt=1)
    elif state == "partial":
        features.update(ack_cnt=2)
    return Flow(
        src="192.0.2.1", dst=dst, proto="UDP" if state == "datagram" else "TCP",
        collector="scapy", capture_state=state, ts=1700000000 + index,
        uid=f"regression-{index:06d}", features=features,
    )


class LivePolicyTests(unittest.TestCase):
    def test_normal_browsing_and_partial_observations(self):
        detector = Detector(live=True)
        observations = [
            observation(i, dst=f"198.51.100.{i+1}")
            for i in range(1, 51)
        ] + [
            observation(i, dst="198.51.100.1", port=50000 + i, state="partial")
            for i in range(51, 71)
        ] + [
            observation(i, dst="192.0.2.53", port=53, state="datagram")
            for i in range(71, 81)
        ]
        events = [detector.score(row) for row in observations]
        self.assertTrue(all(not e["alert"] for e in events))
        self.assertTrue(all(e["policy"] == "capture-v2" for e in events))

    def test_failed_connections_separate_distinct_ports_and_hosts(self):
        detector = Detector(live=True)
        events = [
            detector.score(observation(i, port=1000+i, state="refused"))
            for i in range(12)
        ]
        self.assertFalse(any(e["alert"] for e in events[:-1]))
        self.assertEqual(events[-1]["title"], "Port sweep")

        detector = Detector(live=True)
        events = [
            detector.score(observation(i, dst=f"198.51.100.{i+1}", state="unanswered"))
            for i in range(10)
        ]
        self.assertFalse(any(e["alert"] for e in events[:-1]))
        self.assertEqual(events[-1]["title"], "Host fan-out")

    def test_duplicate_retries_and_mixed_service_activity(self):
        detector = Detector(live=True)
        for i in range(25):
            self.assertFalse(detector.score(observation(i, state="unanswered"))["alert"])
        detector = Detector(live=True)
        for i in range(20):
            self.assertFalse(detector.score(observation(i, port=2000+i))["alert"])
        for i in range(20, 32):
            self.assertFalse(
                detector.score(observation(i, port=2000+i, state="refused"))["alert"]
            )

    def test_shadow_outside_reference_is_not_an_incident(self):
        detector = Detector({
            "features": FEATURES, "class_names": ["BENIGN", "Bot"],
            "report": {"id": "testmodel"},
        }, live=True)
        with patch("core.detector.model.gate", return_value=[{
            "status": "unknown_attack", "proba": np.array([0.99, 0.01]),
            "ood_pval": 0.0046,
        }]), patch("core.detector.model.explain", return_value=(0, {"dst_port": 1.2})):
            event = detector.score(observation(1))
            finding = Detector(detector.engine.b, watch={"198.51.100.1"}, live=True).score(
                observation(1)
            )
        self.assertFalse(event["alert"])
        self.assertEqual(event["model_mode"], "shadow")
        self.assertEqual(event["shadow_status"], "unknown_attack")
        self.assertEqual(event["top_class"], "BENIGN")
        self.assertNotIn("recommendation", event)
        self.assertTrue(finding["alert"])
        self.assertEqual(finding["title"], "Watchlist match")

    def test_case_preserves_older_policy(self):
        with tempfile.TemporaryDirectory() as t:
            store = Store("sqlite:///" + str(Path(t) / "test.db"))
            detector = Detector(watch={"198.51.100.1"}, live=True)
            try:
                first = store.ingest("live", observation(1), detector)
                # Simulate an old retained case with the same source/title.
                with store.db.begin() as conn:
                    conn.execute(update(cases).where(cases.c.id == first["case_id"]).values(
                        latest={"policy": "legacy", "title": "Watchlist match"}
                    ))
                second = store.ingest("live", observation(2), detector)
                third = store.ingest("live", observation(3), detector)
                self.assertNotEqual(first["case_id"], second["case_id"])
                self.assertEqual(second["case_id"], third["case_id"])
            finally:
                store.db.dispose()


def packet(src, dst, sport, dport, flags, data=b""):
    tcp = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, data=data)
    ip = dpkt.ip.IP(src=inet_aton(src), dst=inet_aton(dst), p=6, data=tcp)
    return bytes(dpkt.ethernet.Ethernet(data=ip))


class PacketEvidenceTests(unittest.TestCase):
    def setUp(self):
        capture.flows.clear()
        self.addCleanup(capture.flows.clear)
        self.client, self.server = "192.0.2.1", "198.51.100.1"

    def forward(self, flags):
        capture.on_packet(1700000000, packet(self.client, self.server, 50000, 443, flags))

    def reverse(self, flags):
        capture.on_packet(1700000001, packet(self.server, self.client, 443, 50000, flags))

    def current(self, end="partial"):
        row = capture.summarize(next(iter(capture.flows.values())), end)
        return Flow(**row, uid="test-packet")

    def test_responded_initial_syn(self):
        self.forward(dpkt.tcp.TH_SYN)
        self.reverse(dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK)
        flow = self.current("idle")
        self.assertEqual(flow.capture_state, "responded")
        self.assertEqual(str(flow.src), self.client)
        self.assertEqual(flow.features["dst_port"], 443)

    def test_no_reply_requires_idle_expiration(self):
        self.forward(dpkt.tcp.TH_SYN)
        self.assertEqual(self.current().capture_state, "partial")
        self.assertEqual(self.current("idle").capture_state, "unanswered")
        self.reverse(dpkt.tcp.TH_RST | dpkt.tcp.TH_ACK)
        self.assertEqual(self.current().capture_state, "refused")

    def test_midstream_control_packets_do_not_create_attempts(self):
        self.forward(dpkt.tcp.TH_ACK)
        self.assertEqual(self.current("idle").capture_state, "partial")
        self.assertEqual(self.current("idle").features["fwd_bytes"], 0)

    def test_syn_ack_when_start_not_observed(self):
        self.reverse(dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK)
        flow = self.current("idle")
        self.assertEqual(flow.capture_state, "partial")
        self.assertEqual(str(flow.src), self.client)
        self.assertEqual(flow.features["dst_port"], 443)
