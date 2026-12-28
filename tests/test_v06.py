"""Defensive regression tests for the offline dataset, model export, PCAP and chart."""

import io
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import dpkt
import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from core import model, store
from core.live import CAPTURE_POLICY
from core.schema import FEATURES, KNOWN_CLASSES
from training import dataset, pcap, portable, run


def frame(n):
    return pd.DataFrame(
        np.random.default_rng(12).random((n, len(FEATURES))), columns=FEATURES
    )


class Research(unittest.TestCase):
    def test_device(self):
        with patch("subprocess.check_output", side_effect=FileNotFoundError):
            self.assertEqual(run.hardware("cpu"), {"requested": "cpu"})
            with self.assertRaisesRegex(RuntimeError, "GPU unavailable"):
                run.hardware("t4")
        with (
            patch("subprocess.check_output", return_value="Tesla T4\n"),
            patch("xgboost.build_info", return_value={"USE_CUDA": False}),
        ):
            with self.assertRaisesRegex(RuntimeError, "GPU-enabled"):
                run.hardware("t4")
        with (
            patch("subprocess.check_output", return_value="NVIDIA L4\n"),
            patch("xgboost.build_info", return_value={"USE_CUDA": True}),
        ):
            with self.assertRaisesRegex(RuntimeError, "Choose a T4"):
                run.hardware("t4")

    def test_feature_contract(self):
        x = frame(2)
        x.loc[0, ["duration", "fwd_bytes", "bwd_bytes", "fwd_pkts", "bwd_pkts"]] = [
            0,
            3,
            4,
            2,
            1,
        ]
        orig = x.copy()
        ref = dataset.project(x, "reference34")
        shared = dataset.project(x, "shared21")
        win = dataset.project(x, "windows23")
        self.assertEqual([len(t.columns) for t in (ref, shared, win)], [34, 21, 23])
        self.assertEqual(shared.byte_rate[0], 7000)
        self.assertEqual(shared.pkt_rate[0], 3000)
        self.assertEqual(shared.fwd_pkt_mean[0], 1.5)
        pd.testing.assert_frame_equal(shared, win[shared.columns])
        pd.testing.assert_frame_equal(x, orig)

    def test_holdouts(self):
        n = 1600
        x = frame(n + 4)
        y = np.r_[np.arange(n) % len(KNOWN_CLASSES), 0, 8, 0, 8]
        src = np.r_[np.ones(n), 0, 2, 0, 2]
        ids, _ = dataset.split(x, y, src)
        x.iloc[-2:] = x.iloc[ids["fit"][0]].to_numpy()
        x.loc[n + 3, "init_win_fwd"] = 12
        ids, summary = dataset.split(x, y, src)
        self.assertEqual(ids["monday"].tolist(), [n])
        self.assertEqual(ids["unseen"].tolist(), [n + 1])
        self.assertEqual(summary["removed_monday_matches"], 1)
        self.assertEqual(summary["removed_unseen_matches"], 1)
        self.assertEqual(len(np.unique(np.concatenate(list(ids.values())))), n + 2)

    def test_export_and_corruption(self):
        with TemporaryDirectory() as d, threadpool_limits(1):
            x = dataset.project(frame(496), "windows23")
            y = np.arange(len(x)) % len(KNOWN_CLASSES)
            b = model.fit_partition(
                x.iloc[:320], y[:320], x.iloc[320:480], y[320:480], KNOWN_CLASSES
            )
            folder = Path(d) / "windows23"
            portable.save(b, folder, "windows23")
            run.check_roundtrip(b, portable.load(folder, "windows23"), x.iloc[480:])
            with (folder / "gate.npz").open("ab") as f:
                f.write(b"damaged")
            with self.assertRaisesRegex(ValueError, "damaged"):
                portable.load(folder, "windows23")

    def test_pcap_reader_has_no_live_delivery(self):
        data = io.BytesIO()
        w = dpkt.pcap.Writer(data)
        for i in (0, 1):
            seg = dpkt.tcp.TCP(
                sport=(45000, 443)[i], dport=(443, 45000)[i], flags=(2, 18)[i], win=2000
            )
            a, b = bytes([192, 0, 2, 1 + i]), bytes([192, 0, 2, 2 - i])
            packet = dpkt.ethernet.Ethernet(
                data=dpkt.ip.IP(src=a, dst=b, p=6, data=seg)
            )
            w.writepkt(bytes(packet), ts=1700000000 + i)
        value = data.getvalue()
        with patch("httpx.Client.send", side_effect=AssertionError("network")):
            x, states, meta = pcap.extract(
                io.BufferedReader(pcap.Stream([value[:5], value[5:40], value[40:]]))
            )
        self.assertEqual(states, ["responded"])
        self.assertEqual(x.dst_port.tolist(), [443])
        self.assertEqual(meta["decoded"], 2)
        self.assertEqual(meta["bytes_consumed"], len(value))
        with self.assertRaisesRegex(ValueError, "Truncated"):
            pcap.extract(io.BytesIO(value[:-3]))
        with self.assertRaisesRegex(ValueError, "No closed"):
            pcap.extract(io.BytesIO(value), max_packets=1)
        with self.assertRaisesRegex(ValueError, "official"):
            with pcap.source("https://www.unb.ca.example.org/test.pcap"):
                pass

    def test_series_includes_older_events_omitted_from_sample(self):
        db = store.Store("sqlite://")
        self.addCleanup(db.db.dispose)

        def row(t, policy=CAPTURE_POLICY, alert=False):
            return dict(
                ts=t,
                source="replay",
                body=dict(ts=t, bytes=31, policy=policy, alert=alert),
            )

        rows = [row(99), row(100, alert=True), row(500, "old", True)] + [
            row(3700) for _ in range(1000)
        ]
        with db.db.begin() as c:
            c.execute(store.flows.insert(), rows)
        s = db.snapshot("replay")
        self.assertEqual(len(s["events"]), 1000)
        self.assertEqual(s["total"], 1002)
        self.assertEqual(
            sorted(s["series"]),
            [[0, 1, 1, 31, 1, 31], [80, 0, 1, 31, 1, 31], [719, 1, 1000, 31000, 0, 0]],
        )


if __name__ == "__main__":
    unittest.main()
