"""Offline lab and loopback API checks. No real capture needed."""

from unittest import TestCase
from unittest.mock import patch
from pathlib import Path
from tempfile import TemporaryDirectory
import os, json
import numpy as np
import pandas as pd
from fastapi.testclient import TestClient
from service import create_app, APP
from core.schema import FEATURES
from lab07.benchmark import guard
from lab07.compare import local
from lab07.prepare import hashes
from lab07.jobs import unpack
from lab07.probes import read


class ModelTests(TestCase):
    def test_guard_one_way(self):
        df = pd.DataFrame(
            dict(fwd_bytes=[0, 1, 1, 0, 1, 1, 1], bwd_pkts=[0, 1, 0, 0, 1, 2, 2])
        )
        initial = np.array(["benign"] * 5 + ["class", "unfamiliar"])
        result, _ = guard(
            df,
            [6, 6, 6, 17, 6, 6, 6],
            [
                "partial",
                "refused",
                "unanswered",
                "datagram",
                "responded",
                "partial",
                "unanswered",
            ],
            initial,
            np.array(["benign"] * 4 + ["class"] * 3),
            np.ones(7),
            [0.7, 0.8],
        )
        self.assertEqual(
            result.tolist(),
            ["unfamiliar"] * 3 + ["benign", "unfamiliar", "class", "unfamiliar"],
        )

    def test_protocol_support(self):
        df = pd.DataFrame(dict(fwd_bytes=[1, 1], bwd_pkts=[1, 1]))
        a = np.array(["benign"] * 2)
        out, _ = guard(
            df,
            [6, 17],
            ["partial", "datagram"],
            a,
            a,
            np.array([0.8, 0.8]),
            [0.75, 0.95],
        )
        self.assertEqual(out.tolist(), ["benign", "unfamiliar"])

    def test_training_data(self):
        if not (APP / "colab/Botnet-X-v07-Data.zip").exists():
            self.skipTest("Data kit absent")
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            unpack(path)
            s = read(path / "stress.npz")
            self.assertEqual(100000, len(np.unique(hashes(s))))
            with np.load(path / "real.npz", allow_pickle=False) as z, np.load(
                path / "synthetic.npz", allow_pickle=False
            ) as aug:
                self.assertEqual(
                    np.bincount(z["part"]).tolist(),
                    [600000, 135000, 135000, 100000, 30000],
                )
                self.assertTrue((z["part"][aug["parent"]] == 0).all())
                self.assertEqual(len(np.unique(aug["parent"])), 300000)

    def test_packaged_model(self):
        if not (APP / "shadow-v07/report.json").exists():
            self.skipTest("Build models first")
        item = dict(
            features=dict(
                dict.fromkeys(FEATURES, 0),
                duration=1,
                dst_port=443,
                syn_cnt=1,
                fwd_pkts=1,
                pkt_rate=1,
                init_win_fwd=64000,
                init_win_bwd=-1,
            ),
            capture_state="unanswered",
            proto="TCP",
            first_flags=2,
        )
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "item.jsonl"
            path.write_text(json.dumps(item))
            out = local(path, APP / "shadow-v07")
            self.assertEqual(out["profiles"]["guard"]["total"]["benign"], 0)
            self.assertFalse("features" in str(out))


class SessionTests(TestCase):
    def setUp(self):
        cleanup = TemporaryDirectory()
        self.addCleanup(cleanup.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(cleanup.name)
        self.tokens = {r: r * 32 for r in ["admin", "analyst", "viewer", "sensor"]}
        self.app = create_app(tokens=self.tokens)
        self.addCleanup(self.app.state.store.db.dispose)
        self.client = TestClient(self.app, client=("127.0.0.1", 5151))
        self.addCleanup(self.client.close)
        self.path = Path("data/live-baseline-20261226-113456-543210.jsonl")
        self.path.write_text("test")

    def auth(self, role):
        return {"Authorization": "Bearer " + self.tokens[role]}

    def beat(self, n=2000):
        d = dict.fromkeys(
            "seconds packets packet_queue packet_peak packet_drops flow_queue flow_peak flow_drops unconfirmed delivered early_flushes max_lag_ms".split(),
            0,
        )
        d.update(
            session="1" * 32,
            phase="running",
            diagnostics=n,
            diagnostic_file=self.path.name,
            diagnostic_error=False,
        )
        self.assertEqual(
            self.client.post(
                "/api/collector/health", json=d, headers=self.auth("sensor")
            ).status_code,
            200,
        )

    def push(self, role="analyst"):
        return self.client.post("/api/lab07/compare", json={}, headers=self.auth(role))

    def test_permissions(self):
        for k in ("viewer", "sensor"):
            self.assertEqual(self.push(k).status_code, 403)

    def test_local_only(self):
        with TestClient(self.app, client=("192.0.2.1", 5500)) as c:
            self.assertEqual(
                c.post(
                    "/api/lab07/compare", json={}, headers=self.auth("admin")
                ).status_code,
                403,
            )

    def test_incomplete_and_missing(self):
        for k in (0, 19, 1999, 2001):
            self.beat(k)
            self.assertEqual(self.push().status_code, 409)
        self.beat()
        self.path.unlink()
        self.assertEqual(self.push().status_code, 409)

    def test_redirected_file(self):
        self.beat()
        other = Path("other")
        self.path.rename(other)
        try:
            self.path.symlink_to(other.resolve())
        except OSError:
            self.skipTest("No link support")
        with patch("lab07.compare.local") as score:
            self.assertEqual(self.push().status_code, 409)
            score.assert_not_called()

    def test_server_only_uses_current_file(self):
        self.beat()
        value = {"profiles": {"guard": {"total": {"rows": 2000}}}}
        with patch("lab07.compare.local", return_value=value) as score:
            res = self.client.post(
                "/api/lab07/compare",
                json={"path": "other"},
                headers=self.auth("analyst"),
            )
            self.assertEqual(res.json(), value)
            score.assert_called_once_with(self.path, APP / "shadow-v07")

    def test_assets_from_release(self):
        if not (APP / "web/dist/index.html").is_file():
            self.skipTest("Build first")
        other = Path("web/dist/index.html")
        other.parent.mkdir(parents=True)
        other.write_text("old")
        self.assertEqual(
            self.client.get("/").content, (APP / "web/dist/index.html").read_bytes()
        )

    def test_launchers(self):
        # v0.8 keeps the three offline v0.7 tools and replaces the live launcher.
        for script in ("compare-v07.cmd", "train-v07.cmd", "export-v07.cmd", "launch-v11.cmd"):
            s = (APP / script).read_text()
            f = s.split('if not exist "%~dp0')[1].split('"')[0].replace(chr(92), "/")
            self.assertTrue((APP / f).is_file())
