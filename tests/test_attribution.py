"""Offline adapter and Windows owner-table tests, plus native loopback on Windows."""

import io
import json
import os
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import dpkt
from pydantic import ValidationError
from test_live_policy import observation, packet

import capture
from core.attribution import (
    InterfaceContext,
    WindowsSockets,
    interface_info,
    process_name,
    socket_owners,
)
from core.detector import Flow
from core.launcher import claim_capture
from scripts.monitor import choose_adapter

LOCAL, GATEWAY, PEER = "192.0.2.1", "192.0.2.254", "198.51.100.1"


def local_flow(**changes):
    return dict(
        dict(src=LOCAL, dst=PEER, sport=52000, dport=443, proto="TCP"), **changes
    )


class AttributionTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows collector file lock")
    def test_single_windows_collector(self):
        with (
            tempfile.TemporaryDirectory() as root,
            patch("core.launcher.Path", return_value=Path(root) / "collector.lock"),
        ):
            with claim_capture():
                with self.assertRaises(SystemExit):
                    claim_capture()
            with claim_capture():
                pass

    def test_adapter_scope_and_route_preference(self):
        device = SimpleNamespace(network_name="AdapterA", ips={4: [LOCAL]}, ip=LOCAL)
        routes = [
            (0, 0, "192.0.2.2", "AdapterB", LOCAL, 1),
            (0, 0, "192.0.2.5", "AdapterA", LOCAL, 15),
            (0, 0, GATEWAY, "AdapterA", LOCAL, 5),
        ]
        self.assertEqual(interface_info(device, routes), (LOCAL, GATEWAY))
        self.assertEqual(interface_info(device, routes[:1]), (LOCAL, None))
        device.ips = {4: ["0.0.0.0"]}
        self.assertIsNone(interface_info(device, routes))

    def test_select_adapter_explicitly(self):
        device = SimpleNamespace(
            network_name="selected-NPF", ips={4: [LOCAL]}, ip=LOCAL, description="Wi-Fi"
        )
        loopback = SimpleNamespace(
            network_name="loopback", ips={4: ["127.0.0.1"]}, ip="127.0.0.1"
        )
        with (
            patch("builtins.input", side_effect=["99", "1", ""]),
            patch("builtins.print"),
        ):
            self.assertEqual(choose_adapter([loopback, device], []), "selected-NPF")
            self.assertIsNone(choose_adapter([device], []))
            with self.assertRaises(SystemExit):
                choose_adapter([loopback], [])

    def test_decode_table_and_ambiguous_pid(self):
        def row(pid, status=5):
            return struct.pack(
                "<I4sI4sII",
                status,
                socket.inet_aton(LOCAL),
                socket.htons(52000),
                socket.inet_aton(PEER),
                socket.htons(443),
                pid,
            )

        raw = struct.pack("<I", 2) + row(1234) + row(9, 2)
        self.assertEqual(socket_owners(raw, LOCAL), {(52000, PEER, 443): 1234})
        self.assertEqual(socket_owners(raw, PEER), {})
        self.assertIsNone(
            socket_owners(struct.pack("<I", 2) + row(1) + row(2), LOCAL)[
                52000, PEER, 443
            ]
        )
        with self.assertRaises(ValueError):
            socket_owners(raw[:-2], LOCAL)
        self.assertEqual(
            process_name(r"C:\User Files\Browser\browser.exe"), "browser.exe"
        )
        self.assertIsNone(process_name("bad\nname.exe"))

    def test_exact_four_tuple_bidirectional_and_cache(self):
        context = InterfaceContext(LOCAL, GATEWAY)
        context.backend = Mock()
        context.backend.snapshot.return_value = {(52000, PEER, 443): 444}
        context.backend.name.return_value = "app.exe"
        with patch("core.attribution.time.monotonic", return_value=12):
            for flow in (
                local_flow(),
                local_flow(src=PEER, dst=LOCAL, sport=443, dport=52000),
            ):
                context.observe(flow)
                self.assertEqual(flow["identity"]["app"], "app.exe")
                self.assertNotIn("pid", flow["identity"])
            for flow in (
                local_flow(dport=80),
                local_flow(dst="203.0.113.1"),
                local_flow(sport=50001),
            ):
                context.observe(flow)
                self.assertNotIn("app", flow["identity"])
        self.assertEqual(context.backend.snapshot.call_count, 1)
        self.assertEqual(context.backend.name.call_count, 1)

    def test_disabled_restricted_and_unsupported(self):
        context = InterfaceContext(LOCAL, GATEWAY)
        for flow, expected in [
            (local_flow(), "off"),
            (local_flow(proto="UDP"), "datagram"),
            (local_flow(src="192.0.2.9"), "other"),
        ]:
            context.observe(flow)
            self.assertEqual(flow["identity"]["lookup"], expected)
        context.backend = Mock()
        context.backend.snapshot.return_value = {(52000, PEER, 443): 444}
        context.backend.name.return_value = None
        flow = local_flow()
        context.observe(flow)
        self.assertEqual(flow["identity"]["lookup"], "restricted")
        context.next_read = 0
        context.backend.snapshot.side_effect = OSError()
        flow = local_flow()
        context.observe(flow)
        self.assertEqual(flow["identity"]["lookup"], "unavailable")
        self.assertNotIn("app", flow["identity"])

    def test_reject_untrusted_path_and_metadata(self):
        base = dict(
            address=LOCAL,
            gateway=GATEWAY,
            platform="Windows",
            lookup="matched",
            app="chrome.exe",
        )
        row = observation(0).model_dump(mode="json")
        for bad in (
            dict(app="C:/Programs/chrome.exe"),
            dict(app="C:\\private\\app.exe"),
            dict(app="name\n.exe"),
            dict(pid=42),
            dict(platform="Mac"),
            dict(address=GATEWAY),
            dict(lookup="off"),
            dict(address="203.0.113.18"),
        ):
            with self.assertRaises(ValidationError):
                Flow.model_validate(dict(row, identity=dict(base, **bad)))
        with self.assertRaises(ValidationError):
            Flow.model_validate(
                dict(row, proto="UDP", capture_state="datagram", identity=base)
            )

    def test_live_context_never_in_diagnostic_sample(self):
        context = InterfaceContext(LOCAL, GATEWAY)
        context.backend = Mock()
        context.base["platform"] = "Windows"
        context.backend.snapshot.return_value = {(52000, PEER, 443): 42}
        context.backend.name.return_value = "example.exe"
        out = io.StringIO()
        with (
            patch.object(capture, "interface_context", context),
            patch.object(capture, "diagnostic_writer", out),
            patch.object(capture, "diagnostic_count", 0),
            patch.object(capture, "send") as send,
        ):
            capture.flows.clear()
            self.addCleanup(capture.flows.clear)
            capture.on_packet(
                1700000000, packet(LOCAL, PEER, 52000, 443, dpkt.tcp.TH_SYN)
            )
            capture.flush(True)
            body = send.call_args.args[0]
            self.assertEqual(Flow(**body, uid="flow-test").identity.app, "example.exe")
            self.assertEqual(
                set(json.loads(out.getvalue())),
                {"proto", "capture_state", "features", "first_flags"},
            )
            for value in [LOCAL, GATEWAY, "example.exe"]:
                self.assertNotIn(value, out.getvalue())

    @unittest.skipUnless(sys.platform == "win32", "Windows native socket API")
    def test_local_loopback_has_this_process(self):
        backend = WindowsSockets()
        with socket.socket() as listener, socket.socket() as client:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            client.connect(listener.getsockname())
            conn, _ = listener.accept()
            with conn:
                key = (client.getsockname()[1], "127.0.0.1", listener.getsockname()[1])
                self.assertEqual(backend.snapshot("127.0.0.1").get(key), os.getpid())
                self.assertEqual(
                    backend.name(os.getpid()).lower(),
                    os.path.basename(sys.executable).lower(),
                )
