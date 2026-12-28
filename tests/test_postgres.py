"""Integration test for a fresh PostgreSQL database, opt in with BX_TEST_DATABASE_URL."""

import os
import time
import unittest
import uuid
from core.detector import Detector, Flow
from core.store import Store


@unittest.skipUnless(
    os.getenv("BX_TEST_DATABASE_URL"),
    "Set BX_TEST_DATABASE_URL to a disposable PostgreSQL database",
)
class PostgresTest(unittest.TestCase):
    def test_persistent_incident(self):
        store = Store(os.environ["BX_TEST_DATABASE_URL"])
        self.addCleanup(store.db.dispose)
        self.assertEqual(store.db.dialect.name, "postgresql")
        row = Flow(
            src="192.0.2.1",
            dst="198.51.100.1",
            proto="TCP",
            collector="zeek",
            uid=uuid.uuid4().hex,
            ts=time.time(),
            features=dict(
                dst_port=80,
                duration=20,
                fwd_pkts=4,
                bwd_pkts=0,
                fwd_bytes=32,
                bwd_bytes=0,
                pkt_rate=0.2,
            ),
        )
        hit = store.ingest("replay", row, Detector())
        self.assertTrue(store.ingest("replay", row, Detector())["duplicate"])
        cid = hit["case_id"]
        store.change(cid, 1, "analyst", "Investigating", "Review")
        self.assertEqual(
            store.snapshot("replay")["incidents"][0]["state"], "Investigating"
        )
        self.assertEqual(store.timeline(cid)["history"][0]["note"], "Review")

    def test_live_desk(self):
        from test_live_policy import observation
        from core.review_desk import desk, observation as detail
        from manage import preview_prune

        store = Store(os.environ["BX_TEST_DATABASE_URL"])
        self.addCleanup(store.db.dispose)
        live = observation(1, state="unanswered")
        live.ts = time.time() - 0.001
        live.uid = uuid.uuid4().hex
        saved = store.ingest("live", live, Detector(live=True))
        past = live.model_copy(update={"uid": uuid.uuid4().hex, "ts": live.ts - 3660})
        store.ingest("live", past, Detector(live=True))
        snap = desk(store.db)
        matching = next(
            g for g in snap["groups"] if any(m[0] == saved["id"] for m in g["members"])
        )
        self.assertGreaterEqual(matching["prior"], 1)
        self.assertTrue(snap["states"]["unanswered"]["rows"])
        self.assertEqual(detail(store.db, saved["id"], live.ts)["uid"], live.uid)
        self.assertGreaterEqual(preview_prune(store.db, "live", time.time())[0], 1)

    def test_hour_alert(self):
        from test_live_policy import observation
        from core.review_desk import desk, alert_page

        store = Store(os.environ["BX_TEST_DATABASE_URL"])
        self.addCleanup(store.db.dispose)
        row = observation(1)
        row.uid = uuid.uuid4().hex
        row.ts = time.time() - 1
        result = store.ingest("live", row, Detector(live=True, watch={str(row.dst)}))
        report = desk(store.db)
        page = alert_page(store.db, report["anchor"], report["alert_scope"]["ceiling"])
        self.assertIn(result["id"], [r["id"] for r in page["rows"]])
