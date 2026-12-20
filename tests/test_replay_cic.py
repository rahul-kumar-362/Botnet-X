import json
from pathlib import Path
import tempfile
import unittest

import httpx

from core.schema import FEATURES
from replay_cic import make_flow, read_sample, run


def row(label):
    return {"label": label, "features": dict.fromkeys(FEATURES, 0.0)}


class ReplayImportTests(unittest.TestCase):
    def test_read_and_validate(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.jsonl"
            path.write_text(json.dumps(row("Bot")), encoding="utf-8")
            self.assertEqual(read_sample(path), [row("Bot")])
            with self.assertRaises(ValueError):
                read_sample(path, limit=801)
            path.write_text(json.dumps(row("invented class")), encoding="utf-8")
            with self.assertRaises(ValueError):
                read_sample(path)
        self.assertNotEqual(
            make_flow(row("Bot")["features"], 0, 1700000000, "test")["src"],
            make_flow(row("Bot")["features"], 254, 1700000000, "test")["src"],
        )

    def test_replay_and_model_verification(self):
        events = []
        model = {"id": "candidate", "source": "CIC-IDS-2017"}

        def handler(request):
            self.assertEqual(request.url.host, "127.0.0.1")
            if request.method == "GET":
                self.assertEqual(request.url.path, "/api/overview/replay")
                self.assertEqual(request.headers["Authorization"], "Bearer viewer")
                return httpx.Response(
                    200, json={"model": model, "events": events, "last": None}
                )
            self.assertEqual(request.url.path, "/api/flows/replay")
            self.assertEqual(request.headers["Authorization"], "Bearer sensor")
            flow = json.loads(request.content)
            self.assertNotIn("label", flow)
            self.assertEqual(flow["collector"], "flow")
            prediction = ["Bot", "UNKNOWN_ATTACK"][len(events)]
            events.append(
                {
                    "uid": flow["uid"],
                    "model": "candidate",
                    "prediction": prediction,
                    "alert": True,
                    "shap": [["dst_port", 0.3]],
                }
            )
            return httpx.Response(200, json={"id": len(events)})

        keys = {"viewer": "viewer", "sensor": "sensor"}
        rows = [row("Bot"), row("DoS slowloris")]
        with httpx.Client(
            base_url="http://127.0.0.1:8765",
            transport=httpx.MockTransport(handler),
        ) as client:
            with self.assertRaises(RuntimeError):
                run(client, keys, rows, expected_model="other")
            self.assertEqual(events, [])
            result = run(
                client, keys, rows, expected_model="candidate", progress=lambda _: None
            )
        self.assertEqual(result["summary"]["model_events"], 2)
        self.assertEqual(result["summary"]["known_exact"], 1)
        self.assertEqual(result["summary"]["held_out_unknown"], 1)
        self.assertEqual(result["summary"]["explained"], 2)
