"""v0.8 integration checks run entirely on temporary, invented records."""

from pathlib import Path
import hashlib, json, tempfile, unittest
from unittest.mock import patch
import pandas as pd
from sqlalchemy import select
import test_validation as validation
from test_validation import auth
from test_live_policy import observation
from test_reliability import BUNDLE
from core.detector import Detector
from core.review_desk import desk, group
from core.store import Store, audit
from scripts.preflight08 import local_keys, check_db, backup_db, verify
from lab08.transfer import split, BASE

ROOT = Path(__file__).resolve().parents[1]


class DeskTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.db = self.path / "db.sqlite"
        self.store = Store("sqlite:///" + str(self.db))
        self.addCleanup(self.store.db.dispose)

    def test_group_boundaries(self):
        d = Detector(live=True)
        row = d.score(observation(1, state="unanswered"))
        changed = dict(row, identity=dict(app="browser.exe"))
        alert = dict(row, alert=True)
        gap = dict(changed, capture_gap=True)
        old = dict(row, policy="earlier")
        v = group(
            [
                (1, row, None),
                (2, changed, None),
                (3, alert, "expected"),
                (4, old, None),
                (5, gap, None),
            ],
            [old, row],
            row["ts"],
        )
        self.assertEqual(sum(v["bins"]), 4)
        self.assertEqual(v["totals"]["other_policy"], 1)
        self.assertEqual(v["totals"]["pending"], 3)
        self.assertEqual(v["totals"]["one_way"], 4)
        self.assertEqual(
            [(g["focus"], g["prior"]) for g in v["groups"]], [("alert", 1), ("gap", 0)]
        )
        self.assertEqual(v["groups"][0]["members"][0][0], 3)

    def test_history_source_and_window(self):
        d = Detector(live=True)
        for n in [0, 1, 2, 3, 4, 5, 6, 7]:
            flow = observation(n)
            flow.ts = 1700000000 + [0, -3600, -3601, -90000, -90001, 1, -22, -3666][n]
            self.store.ingest("replay" if n >= 6 else "live", flow, d)
        result = desk(self.store.db, 1700000000)
        self.assertEqual(result["totals"]["rows"], 2)
        self.assertEqual(result["groups"][0]["prior"], 2)
        self.assertEqual(result["bins"][0], 1)
        with patch("core.review_desk.CURRENT", 1), patch("core.review_desk.PRIOR", 1):
            v = desk(self.store.db, 1700000000)
            self.assertTrue(v["limited"] and v["prior_limited"])
            self.assertEqual(v["groups"][0]["last"], 1700000000)
            self.assertEqual(v["prior_scanned"], 1)

    def test_scorer_recovers_and_does_not_suppress_watch_alert(self):
        d = Detector(BUNDLE, watch={"198.51.100.1"}, live=True)
        with (
            patch.object(
                d,
                "_shadow",
                side_effect=[RuntimeError("test"), dict(model_mode="shadow")],
            ) as scorer,
            patch("core.detector.time.monotonic", return_value=100) as now,
        ):
            self.assertTrue(self.store.ingest("live", observation(1), d)["case_id"])
            self.assertTrue(d.shadow_health()["waiting"])
            now.return_value = 159
            self.assertTrue(d.score(observation(2))["alert"])
            self.assertEqual(scorer.call_count, 1)
            now.return_value = 160
            self.assertEqual(d.score(observation(3))["model_mode"], "shadow")
            self.assertEqual(
                d.shadow_health(),
                dict(enabled=True, waiting=False, failures=1, skipped=1),
            )
            saved = desk(self.store.db, 1700000010)
            self.assertEqual(saved["totals"]["errors"], 1)
            self.assertEqual(saved["totals"]["alerts"], 1)

    def test_nonfinite_model_output(self):
        d = Detector(BUNDLE, live=True)
        with patch.object(d, "_shadow", return_value={"odd": float("nan")}):
            item = d.score(observation(1))
            self.assertTrue(item["shadow_error"])
            self.assertNotIn("odd", item)
            json.dumps(item, allow_nan=False)

    def test_verified_backup(self):
        self.store.ingest("live", observation(2), Detector(live=True))
        new = backup_db(self.db, self.path / "copies")
        self.assertEqual(check_db(new), check_db(self.db))
        replica = Store("sqlite:///" + str(new))
        try:
            self.assertEqual(desk(replica.db, 1700000010)["totals"]["rows"], 1)
        finally:
            replica.db.dispose()
        with patch("scripts.preflight08.shutil.disk_usage") as space:
            space.return_value.free = 0
            with self.assertRaises(ValueError):
                backup_db(self.db, self.path / "copies")

    def test_corrupted_release_and_keys(self):
        keys = self.path / "keys.json"
        keys.write_text(json.dumps(dict.fromkeys(validation.ROLES, "x" * 45)))
        with self.assertRaises(ValueError):
            local_keys(keys)
        keys.write_text(json.dumps({k: k * 12 for k in validation.ROLES}))
        local_keys(keys)
        names = "capture.py run.py web/dist/index.html scripts/monitor.py service.py launch-v11.cmd core/review_desk.py core/windows_checks.py core/session08.py core/triage.py scripts/check09.py lab09/results.json".split()
        for name in names:
            path = self.path / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(b"fixture")
        (self.path / "SHA256SUMS.txt").write_text(
            "".join(
                hashlib.sha256(b"fixture").hexdigest() + "  " + k + "\n" for k in names
            )
        )
        self.assertEqual(verify(self.path), len(names))
        path.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            verify(self.path)


class DeskAPI(unittest.TestCase):
    def setUp(self):
        self.ctx = validation.ValidationTests()
        self.addCleanup(self.ctx.doCleanups)
        self.ctx.setUp()
        self.client = self.ctx.client
        self.assertEqual(self.ctx.submit().status_code, 200)

    def test_alert_access(self):
        url = "/api/desk/alerts?anchor=1700000001&ceiling=100"
        for role, code in ((None, 401), ("sensor", 403), ("viewer", 200)):
            self.assertEqual(
                self.client.get(url, headers=auth(role) if role else {}).status_code,
                code,
            )
        for bad in (
            "&before=-1",
            "&anchor=nan",
            "&anchor=inf",
            "&ceiling=999999999999999999999",
        ):
            self.assertEqual(
                self.client.get(url + bad, headers=auth("viewer")).status_code, 422
            )

    def test_permissions_and_pinned_detail(self):
        self.assertEqual(self.client.get("/api/desk").status_code, 401)
        self.assertEqual(
            self.client.get("/api/desk", headers=auth("sensor")).status_code, 403
        )
        g = self.client.get("/api/desk", headers=auth("viewer")).json()["groups"][0]
        self.assertEqual(g["counts"]["unfamiliar"], 1)
        fid, t, *_ = g["members"][0]
        url = f"/api/desk/flow/{fid}?ts="
        self.assertEqual(
            self.client.get(url + str(t + 1), headers=auth("viewer")).status_code, 404
        )
        self.assertEqual(
            self.client.get(url + str(t), headers=auth("sensor")).status_code, 403
        )
        result = self.client.get(url + str(t), headers=auth("analyst")).json()
        self.assertEqual(result["reverse_packets"], 2)
        self.assertEqual(result["assessment"], "unfamiliar")
        self.assertIn("free_mib", self.ctx.snapshot()["disk"])

    def test_readonly_retention_plan(self):
        from manage import preview_prune, preview_engine
        from sqlalchemy.exc import OperationalError
        from sqlalchemy import delete
        from core.store import flows

        self.assertEqual(self.ctx.review().status_code, 200)
        db = preview_engine("sqlite:///data/test.db")
        self.addCleanup(db.dispose)
        self.assertEqual(preview_prune(db, "live", self.ctx.row["ts"] + 1), (1, 1))
        self.assertEqual(preview_prune(db, "replay", self.ctx.row["ts"] + 1), (0, 0))
        self.assertEqual(preview_prune(db, "live", self.ctx.row["ts"]), (0, 0))
        with self.assertRaises(OperationalError), db.begin() as conn:
            conn.execute(delete(flows))
        with self.assertRaises(SystemExit):
            preview_engine("sqlite:///missing.db")
        self.assertFalse(Path("missing.db").exists())

    def test_review_revision_and_audit(self):
        self.assertEqual(self.ctx.review().status_code, 200)
        self.assertEqual(self.ctx.review().status_code, 409)
        self.assertEqual(
            self.client.get("/api/desk", headers=auth("viewer")).json()["totals"][
                "expected"
            ],
            1,
        )
        self.assertEqual(self.ctx.review(label="clear", version=1).status_code, 200)
        with self.ctx.store.db.connect() as conn:
            rows = conn.execute(select(audit).order_by(audit.c.id)).all()
        self.assertEqual(len(rows), 2)
        self.assertIn("clear", rows[1].note)
        self.assertIsNone(rows[0].case_id)
        self.assertEqual(
            self.client.get("/api/desk", headers=auth("viewer")).json()["totals"][
                "pending"
            ],
            1,
        )


class ResearchTest(unittest.TestCase):
    def test_test_inputs_exclude_even_discarded_conflicts(self):
        def frame(pairs):
            return pd.DataFrame(
                [(6, p, 1, 5, t) for p, t in pairs],
                columns=["protocol", "port", "seconds", "packets", "target"],
            )

        a, b, c = split(
            {
                BASE: frame([(80, 1), (80, 0), (81, 1)]),
                "other": frame([(82, 0)]),
                "test": frame(
                    [(80, 0), (81, 0), (82, 0), (83, 1), (83, 0), (84, 0), (84, 0)]
                ),
            },
            "test",
        )
        self.assertEqual(list(a.port), [81, 82])
        self.assertEqual(len(b), 4)
        self.assertEqual(list(c.port), [84])
        self.assertFalse(set(a.id) & set(b.id))

    def test_published_counts(self):
        data = json.loads((ROOT / "lab08/transfer.json").read_text())["results"]
        for held, fold in data.items():
            self.assertEqual(fold["rows"] + fold["excluded"], fold["labelled"])
            for name in ("pooled", "single"):
                self.assertNotIn(held, fold[name]["fit"])
                for view, size in [("observations", "rows"), ("unique", "distinct")]:
                    segment = fold[name][view]
                    self.assertEqual(
                        segment["All"]["positive"] + segment["All"]["negative"],
                        fold[size],
                    )
                    for k, n in segment["All"].items():
                        self.assertEqual(segment["TCP"][k] + segment["UDP"][k], n)
