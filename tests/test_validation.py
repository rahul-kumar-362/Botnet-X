"""Exercise retention, authorization and review statistics through the local API."""

import os
import tempfile
import time
import unittest
from unittest.mock import patch

import numpy as np
from fastapi.testclient import TestClient
from test_live_policy import observation

from core.schema import FEATURES
from core.validation import shadow_result
from service import ROLES, create_app


def auth(role):
    return {"Authorization": "Bearer " + role * 12}


class ValidationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        origin = os.getcwd()
        os.chdir(tmp.name)
        self.addCleanup(os.chdir, origin)
        bundle = dict(
            features=FEATURES, class_names=["BENIGN", "Bot"], report={"id": "candidate"}
        )
        with (
            patch("service.active_bundle", return_value=bundle),
            patch("service.indicators", return_value={"198.51.100.9"}),
        ):
            self.app = create_app(
                db_url="sqlite:///data/test.db",
                tokens={role: role * 12 for role in ROLES},
            )
        self.client = TestClient(self.app)
        self.store = self.app.state.store
        self.addCleanup(self.store.db.dispose)
        self.addCleanup(self.client.close)
        self.row = observation(1).model_dump(mode="json")
        self.row.update(
            ts=time.time() - 5,
            identity=dict(
                address="192.0.2.1",
                gateway="192.0.2.254",
                platform="Windows",
                app="example.exe",
                lookup="matched",
            ),
        )

    def submit(self, row=None, source="live"):
        result = dict(
            status="unknown_attack",
            proba=np.array([0.99, 0.01]),
            ood_pval=0.0046,
            set_classes=["BENIGN"],
            ood_triggered=True,
        )
        with (
            patch("core.detector.model.gate", return_value=[result]),
            patch("core.detector.model.explain", return_value=(0, {"dst_port": 0.45})),
        ):
            return self.client.post(
                "/api/flows/" + source, headers=auth("sensor"), json=row or self.row
            )

    def review(self, role="analyst", label="expected", version=0, uid=None):
        return self.client.post(
            "/api/reviews/live",
            headers=auth(role),
            json=dict(uid=uid or self.row["uid"], label=label, version=version),
        )

    def snapshot(self, source="live"):
        return self.client.get("/api/overview/" + source, headers=auth("viewer")).json()

    def test_private_context_scoped_to_live(self):
        self.assertEqual(self.submit(source="replay").status_code, 422)
        self.assertEqual(self.submit().status_code, 200)
        event = self.snapshot()["events"][0]
        self.assertEqual(event["identity"]["app"], "example.exe")
        self.assertFalse(event["alert"])
        self.assertTrue(event["outside_reference"])
        self.assertEqual(event["assessment"], "unfamiliar")
        self.assertIsNone(self.snapshot("replay")["validation"])

    def test_review_permissions_version_and_undo(self):
        self.submit()
        for role in ["viewer", "sensor"]:
            self.assertEqual(self.review(role).status_code, 403)
        self.assertEqual(self.review(label="benign").status_code, 422)
        self.assertEqual(self.review(uid="missing-uid").status_code, 404)
        self.assertEqual(self.review().json()["version"], 1)
        self.assertEqual(self.review().status_code, 409)
        snap = self.snapshot()
        self.assertEqual(snap["events"][0]["review"]["label"], "expected")
        self.assertEqual(
            snap["validation"]["expected"], dict(total=1, alerts=0, suggested=1)
        )
        self.assertEqual(self.review("admin", "threat", 1).status_code, 200)
        self.assertEqual(self.snapshot()["validation"]["threat"]["total"], 1)
        self.assertEqual(self.review(label="clear", version=2).status_code, 200)
        self.assertEqual(self.snapshot()["validation"]["threat"]["total"], 0)
        self.assertEqual(self.snapshot()["incidents"], [])

    def test_incident_retains_evidence_and_prune_removes_review(self):
        res = self.submit(dict(self.row, dst="198.51.100.9"))
        cid = res.json()["case_id"]
        self.review()
        snap = self.snapshot()
        self.assertEqual(snap["validation"]["expected"]["alerts"], 1)
        self.assertEqual(snap["incidents"][0]["latest"]["review"]["label"], "expected")
        self.assertEqual(
            self.store.timeline(cid)["events"][0]["review"]["label"], "expected"
        )
        self.assertEqual(
            self.store.snapshot("live", "another")["validation"]["expected"]["total"], 0
        )
        self.store.prune("replay", time.time())
        self.assertEqual(self.snapshot()["validation"]["expected"]["total"], 1)
        self.store.prune("live", time.time())
        self.assertEqual(self.snapshot()["validation"]["expected"]["total"], 0)
        self.assertEqual(self.review().status_code, 404)

    def test_independent_assessment(self):
        row = dict(
            collector="scapy",
            policy="capture-v2",
            model="demo",
            model_mode="shadow",
            shadow_status="known",
            top_class="BENIGN",
        )
        self.assertIsNone(shadow_result(row))
        self.assertEqual(shadow_result(dict(row, prediction_set=["Bot"])), "class")
        self.assertEqual(shadow_result(dict(row, prediction_set=["BENIGN"])), "benign")
        self.assertEqual(
            shadow_result(
                dict(row, prediction_set=["BENIGN", "Bot"], shadow_status="ambiguous")
            ),
            "ambiguous",
        )
        self.assertIsNone(
            shadow_result(dict(row, prediction_set=["Bot"], policy="legacy"))
        )
