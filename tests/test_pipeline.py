import os, time, tempfile, unittest
from pathlib import Path
from fastapi.testclient import TestClient
import dpkt
from socket import inet_aton
from service import create_app, ROLES
from core.schema import FEATURES
from core.detector import Detector, Flow
from core import model
from train import fit
import capture


def sample(i=0, ts=None):
    return dict(
        uid=f"sample-{i:04}",
        src="10.0.0.12",
        dst="192.0.2.16",
        proto="TCP",
        ts=ts or time.time(),
        features={
            **dict.fromkeys(FEATURES, 0),
            "dst_port": 443,
            "duration": 1,
            "fwd_pkts": 301,
            "fwd_bytes": 60400,
            "syn_cnt": 102,
            "pkt_rate": 301,
        },
    )


def auth(role):
    return {"Authorization": "Bearer " + role * 12}


class ServiceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cur = os.getcwd()
        os.chdir(tmp.name)
        self.addCleanup(os.chdir, cur)
        app = create_app(tokens={k: k * 12 for k in ROLES})
        self.addCleanup(app.state.store.db.dispose)
        self.app = app
        self.client = TestClient(app)
        self.addCleanup(self.client.close)

    def push(self, row):
        return self.client.post("/api/flows/live", json=row, headers=auth("sensor"))

    def overview(self, source="live"):
        return self.client.get("/api/overview/" + source, headers=auth("viewer")).json()

    def test_permissions(self):
        self.assertEqual(self.client.get("/api/overview/live").status_code, 401)
        self.assertEqual(
            self.client.get("/api/overview/live", headers=auth("sensor")).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                "/api/flows/live", headers=auth("admin"), json=sample()
            ).status_code,
            403,
        )
        self.assertEqual(self.client.get("/health").json(), {"ok": True})

    def test_validation(self):
        for row in (
            sample(ts=1300000000),
            dict(sample(), features={}),
            dict(sample(), src="bad"),
        ):
            self.assertEqual(self.push(row).status_code, 422)
        bad = sample()
        bad["features"]["dst_port"] = 70000
        self.assertEqual(self.push(bad).status_code, 422)
        self.assertEqual(self.overview()["total"], 0)

    def test_incident(self):
        def scoped(i=0):
            row = sample(i)
            row.update(
                collector="scapy",
                capture_state="unanswered",
                dst="8.8.8.8",
                identity=dict(
                    address=row["src"], gateway="10.0.0.1", platform="Windows", lookup="off"
                ),
            )
            row["features"].update(fwd_pkts=301, syn_cnt=301, fwd_bytes=0)
            return row

        row = scoped()
        self.assertEqual(self.push(row).json()["case_id"], 1)
        self.assertTrue(self.push(row).json()["duplicate"])
        self.push(scoped(1))
        data = self.overview()
        self.assertEqual(data["incidents"][0]["count"], 2)
        self.assertEqual(self.overview("replay")["incidents"], [])

        def change(version, action, role="analyst"):
            return self.client.post(
                "/api/incidents/1",
                headers=auth(role),
                json=dict(version=version, action=action),
            ).status_code

        self.assertEqual(change(2, "Investigating", "viewer"), 403)
        self.assertEqual(change(2, "Investigating"), 200)
        self.assertEqual(change(2, "Open"), 409)
        self.assertEqual(change(3, "Propose"), 200)
        self.assertEqual(change(4, "Approve"), 403)
        self.assertEqual(change(4, "Approve", "admin"), 200)
        self.assertEqual(change(5, "Resolved"), 409)
        self.assertEqual(change(5, "Withdraw"), 200)
        self.assertEqual(change(6, "Resolved"), 200)
        self.assertEqual(len(self.overview()["history"]), 5)
        self.assertEqual(self.push(sample(2)).json()["case_id"], 2)
        self.assertEqual(len(self.app.state.store.timeline(1)["events"]), 2)

    def test_replay(self):
        row = sample(ts=1400000000)
        self.assertEqual(
            self.client.post(
                "/api/flows/replay", headers=auth("sensor"), json=row
            ).status_code,
            200,
        )
        self.assertIsNone(self.overview()["last"])
        self.assertEqual(self.overview("replay")["total"], 1)

    def test_key_file(self):
        from service import keys

        self.assertEqual(keys(), keys())
        self.assertEqual(len(set(keys().values())), 4)

    def test_zeek(self):
        r = capture.zeek(
            {
                "proto": "tcp",
                "id.orig_h": "10.0.0.1",
                "id.resp_h": "192.0.2.1",
                "id.resp_p": 443,
                "ts": time.time(),
                "orig_pkts": 2,
                "resp_pkts": 1,
                "orig_ip_bytes": 240,
                "resp_ip_bytes": 120,
            }
        )
        self.assertEqual(self.push(dict(r, uid="testzeek1")).status_code, 200)
        self.assertFalse(self.overview()["events"][0]["alert"])

    def test_offline_capture(self):
        capture.flows.clear()
        for proto in (dpkt.tcp.TCP, dpkt.udp.UDP):
            for a, b in [(1000, 443), (443, 1000)]:
                src, dst = "192.0.2.1", "192.0.2.2"
                if a == 443:
                    src, dst = dst, src
                ip = dpkt.ip.IP(
                    src=inet_aton(src),
                    dst=inet_aton(dst),
                    p=6 if proto == dpkt.tcp.TCP else 17,
                    data=proto(sport=a, dport=b),
                )
                capture.on_packet(time.time(), bytes(dpkt.ethernet.Ethernet(data=ip)))
        self.assertEqual(len(capture.flows), 2)
        for i, f in enumerate(capture.flows.values()):
            row = capture.summarize(f)
            self.assertEqual(row["features"]["bwd_pkts"], 1)
            self.assertEqual(self.push(dict(row, uid=f"packet-{i}")).status_code, 200)

    def test_peer_correlation(self):
        d = Detector()
        for t in range(4):
            for host in range(3):
                r = sample(ts=100 + t * 10)
                r["src"] = f"10.0.0.{host + 1}"
                hit = d.score(Flow(**r))
        self.assertEqual(hit["title"], "Coordinated periodic traffic")

    def test_synthetic(self):
        b = fit(synthetic=True)
        b["report"]["id"] = "test"
        result = Detector(b).score(Flow(**sample()))
        self.assertEqual(len(result["shap"]), 5)
        self.assertTrue(0 <= result["p"] <= 1)
        self.assertEqual(len(result["costs"]), 4)
        Path("models/test").mkdir(parents=True)
        Path("models/active").write_text("test")
        model.save(b, "models/test/bundle.pkl")
        with self.assertRaises(RuntimeError):
            create_app()

    def test_backup_retention(self):
        from manage import backup
        import sqlite3
        from contextlib import closing

        self.push(sample())
        backup("data/console.db", "copy.db")
        with self.assertRaises(FileExistsError):
            backup("data/console.db", "copy.db")
        self.assertEqual(self.app.state.store.prune("live", time.time() + 1), 1)
        self.assertEqual(self.overview()["total"], 0)
        backup("copy.db", "restored.db")
        with closing(sqlite3.connect("restored.db")) as restored:
            self.assertEqual(
                restored.execute("select count(*) from flows").fetchone()[0], 1
            )

    def test_shift(self):
        from core.monitor import population_shift

        rows = [dict(collector="zeek", bytes=500)] * 400
        self.assertFalse(population_shift(rows)["review"])
        self.assertIsNone(population_shift(rows[:399]))
        self.assertTrue(
            population_shift([dict(collector="zeek", bytes=60000)] * 200 + rows[:200])[
                "review"
            ]
        )

    def test_watchlist(self):
        event = sample()
        event["features"]["syn_cnt"] = 0
        self.assertEqual(
            Detector(watch={event["dst"]}).score(Flow(**event))["title"],
            "Watchlist match",
        )
