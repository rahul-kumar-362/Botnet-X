"""In-memory Ethernet fixtures written only to temporary files. No sockets."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dpkt
import numpy as np

from training import focus
from training.dataset import PROFILES

SRC = "192.0.2.1"
DST = "192.0.2.2"


def fixture(path, kind, second=False):
    # Short decoder fixtures with independent known payload sizes and timing.
    count = {"scan": 12, "normal": 1, "ssh": 5, "beacon": 8}[kind]
    if second:
        count = {"scan": 13, "normal": 8, "ssh": 3, "beacon": 9}[kind]
    with path.open("wb") as file:
        w = dpkt.pcap.Writer(file)
        for i in range(count):
            port = {"ssh": 22, "scan": 5000 + i}.get(kind, 8080)
            start = (
                1700000000
                + int(second) * 86400
                + i
                * (
                    35
                    if second and kind in ("beacon", "normal")
                    else 31
                    if kind == "beacon"
                    else 2
                )
            )
            frames = (
                [(0, 2, b""), (1, 20, b"")]
                if kind == "scan"
                else [(0, 2, b""), (1, 18, b""), (0, 24, b"abc"), (1, 24, b"abcd")]
            )
            for j, (reverse, flags, data) in enumerate(frames):
                ips = [bytes([192, 0, 2, 1]), bytes([192, 0, 2, 2])]
                ports = [40000 + i, port]
                tcp = dpkt.tcp.TCP(
                    sport=ports[reverse],
                    dport=ports[1 - reverse],
                    flags=flags,
                    win=2048,
                    data=data,
                )
                ip = dpkt.ip.IP(src=ips[reverse], dst=ips[1 - reverse], p=6, data=tcp)
                w.writepkt(bytes(dpkt.ethernet.Ethernet(data=ip)), ts=start + j * 0.125)


class FocusTest(unittest.TestCase):
    def test_ai_alone(self):
        g = {
            "cls": 1,
            "status": "known",
            "proba": np.array([0.001, 0.999]),
            "set_classes": ["PortScan"],
            "ood_pval": 0.5,
            "anom_score": 0.2,
        }
        f = dict.fromkeys(PROFILES["windows23"], 1)
        row = {
            "src": SRC,
            "dst": DST,
            "ts": 1,
            "features": f,
            "capture_state": "partial",
            "capture_gap": False,
        }
        with (
            patch.object(focus.model, "gate", return_value=[g]),
            patch.object(focus.model, "explain", return_value=(1, {})),
        ):
            trace, _ = focus.investigate(
                [row], {"features": list(f), "class_names": ["BENIGN", "PortScan"]}
            )
        self.assertEqual(trace[0]["alerts"], {"scan": "AI"})
        self.assertEqual(trace[0]["simulated_recommendation"], "log")
        self.assertTrue(trace[0]["review"])

    def test_invisible(self):
        t = focus.summarize([{"label": "scan", "trace": []}])
        self.assertEqual(
            (t["scan"]["missed"], t["scan"]["no_visible_positive"]), (1, 1)
        )

    @unittest.skipUnless(
        os.environ.get("BX_REAL23"), "Set BX_REAL23 to the baseline model folder"
    )
    def test_replay(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            folder = Path(os.environ["BX_REAL23"])
            dev = root / "dev.json"
            for second in (False, True):
                spec = {"session": str(second), "clips": []}
                for kind in (*focus.KINDS, "normal"):
                    path = root / (kind + str(second) + ".pcap")
                    fixture(path, kind, second)
                    spec["clips"].append(
                        {"path": path.name, "label": kind, "src": SRC, "dst": DST}
                    )
                manifest = root / "manifest.json"
                manifest.write_text(json.dumps(spec))
                out = root / "test.json" if second else dev
                focus.audit(manifest, folder, out, dev if second else None)
                run = json.loads(out.read_text())
                self.assertEqual(run["ssh_min"], 4)
                for clip in run["clips"]:
                    tr = clip["trace"]
                    print(
                        clip["label"],
                        clip["capture"]["counts"]["packets"],
                        len(tr),
                        tr[-1]["model"],
                        tr[-1]["alerts"],
                        tr[-1].get("simulated_recommendation"),
                    )
                    self.assertFalse(any(clip["projection_changes"].values()))
                    if second and clip["label"] == "ssh":
                        self.assertNotIn("ssh", tr[-1]["rules"])
                    elif second and clip["label"] == "normal":
                        self.assertIn("beacon", tr[-1]["rules"])
                    elif clip["label"] != "normal":
                        self.assertIn(clip["label"], tr[-1]["rules"])
                        self.assertEqual(len(tr[-1]["simulated_costs"]), 4)
                        self.assertTrue(tr[-1]["shap"])
                expected = [
                    8080,
                    0.375,
                    2,
                    2,
                    3,
                    4,
                    3,
                    0,
                    1.5,
                    4,
                    0,
                    2,
                    4 / 0.375,
                    7 / 0.375,
                    0.125,
                    0.125,
                    0.125,
                    0.25,
                    0.25,
                    1.75,
                    0.6,
                    2048,
                    2048,
                ]
                np.testing.assert_allclose(
                    [tr[0]["features"][k] for k in PROFILES["windows23"]], expected
                )
                if not second:
                    spec["session"] = "renamed"
                    manifest.write_text(json.dumps(spec))
                    with self.assertRaisesRegex(ValueError, "Repeated"):
                        focus.audit(manifest, folder, root / "repeat.json", dev)
