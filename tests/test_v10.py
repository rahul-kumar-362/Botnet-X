"""Failure injection and alert pagination on isolated databases."""

import tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from sqlalchemy import event, func, select, update
from core.store import Store, flows, cases
from core.review_desk import desk, alert_page
from core.detector import Detector
from test_live_policy import observation


class Reliability(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.store = Store("sqlite:///" + str(Path(directory.name) / "local.db"))
        self.addCleanup(self.store.db.dispose)
        self.detector = Detector(watch={"198.51.100.1"}, live=True)
        self.tracker = self.detector.capture_tracker

    def submit(self, i, **opts):
        return self.store.ingest(
            "live", observation(i, state="unanswered", **opts), self.detector
        )

    def fail_write(self, i):
        def fail(conn, cursor, statement, *args):
            if statement.lower().startswith("insert into flows"):
                raise RuntimeError("write fault")

        event.listen(self.store.db, "before_cursor_execute", fail)
        try:
            with self.assertRaisesRegex(RuntimeError, "write fault"):
                self.submit(i)
        finally:
            event.remove(self.store.db, "before_cursor_execute", fail)

    def test_rollback_retry_duplicate(self):
        self.submit(1)
        t = self.tracker
        original = (self.detector.clock, t.risk.copy(), t.last_ts.copy())
        self.fail_write(2)
        self.assertEqual(original, (self.detector.clock, t.risk, t.last_ts))
        self.assertEqual(len(t.hist["192.0.2.1"]), 1)
        self.assertFalse(self.submit(2)["duplicate"])
        self.assertTrue(self.submit(2)["duplicate"])
        self.assertEqual(len(t.hist["192.0.2.1"]), 2)
        with self.store.db.connect() as c:
            self.assertEqual(c.scalar(select(func.count()).select_from(cases)), 1)
            self.assertEqual(c.scalar(select(func.count()).select_from(flows)), 2)

    def test_failed_eviction(self):
        t = self.tracker
        for i in range(4096):
            t.hist[str(i)].append((1, "host", 443, "unanswered", 0))
            t.last_ts[str(i)] = i
            t.risk[str(i)] = 0.25
        self.fail_write(1)
        self.assertEqual(len(t.hist), 4096)
        self.assertEqual(t.last_ts["0"], 0)
        self.assertEqual(t.risk["0"], 0.25)
        self.assertNotIn("192.0.2.1", t.hist)
        self.assertEqual(self.detector.clock, 0)

    def test_hour_paging_and_late_arrival(self):
        now = 1700000100
        db = self.store.db
        self.submit(-3600)
        ids = [self.submit(i)["id"] for i in range(52)]
        self.submit(60, dst="198.51.100.5")
        self.submit(101)
        with patch("core.review_desk.CURRENT", 1):
            report = desk(db, now)
        scope = report["alert_scope"]
        self.assertEqual(scope, dict(ceiling=ids[-1], total=52, outside=52))
        self.submit(65)
        first = alert_page(db, now, scope["ceiling"])
        second = alert_page(db, now, scope["ceiling"], first["next"])
        self.assertIsNone(second["next"])
        self.assertEqual([r["id"] for r in first["rows"] + second["rows"]], ids[::-1])
        with patch("core.store.time.time", return_value=now):
            self.assertEqual(self.store.snapshot("live")["last"], 1700000065)

    def test_legacy_policy(self):
        self.submit(1)
        db = self.store.db
        with db.begin() as c:
            body = c.scalar(select(flows.c.body))
            c.execute(update(flows).values(body=dict(body, policy="legacy")))
        self.assertEqual(desk(db, 1700000005)["alert_scope"]["total"], 0)
        self.assertEqual(alert_page(db, 1700000005, 100)["rows"], [])

    def test_commit_failure(self):
        def abort(conn):
            raise RuntimeError("commit fault")

        db = self.store.db
        event.listen(db, "commit", abort)
        try:
            with self.assertRaisesRegex(RuntimeError, "commit fault"):
                self.submit(1)
        finally:
            event.remove(db, "commit", abort)
        self.assertFalse(self.tracker.hist)
        self.assertFalse(self.submit(1)["duplicate"])


class DirectionStudy(unittest.TestCase):
    def test_excludes_even_conflicting_training_matches(self):
        import pandas as pd
        from lab10.direction import separate

        def frame(rows):
            return pd.DataFrame(rows, columns=["port", "target"]).assign(
                protocol=17, seconds=1, packets=3
            )

        fit, control, unique, allrows = separate(
            frame([(1, 1), (1, 0), (2, 0)]),
            frame([(1, 1), (2, 1), (3, 0), (3, 0), (4, 0), (4, 1)]),
        )
        self.assertEqual(list(unique.port), [3])
        self.assertEqual(list(allrows.port), [3, 3, 4, 4])
        self.assertFalse(set(fit.id) & set(control.id))
