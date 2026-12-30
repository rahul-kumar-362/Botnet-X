import json
from pathlib import Path
from unittest import TestCase

from training.combined_report import render


class ReportTest(TestCase):
    def test_aggregate_tables_match_all_arms_and_reconcile_counts(self):
        root = Path(__file__).resolve().parents[1]
        e = json.loads(
            (root / "docs/combined-evidence.json").read_text(encoding="utf8")
        )
        audit = json.loads(
            (root / "assets07/improved_audit.json").read_text(encoding="utf8")
        )
        expected = (root / "docs/combined-tables.md").read_text(encoding="utf8")
        self.assertEqual(render(e, audit), expected)
        for t in e["test"].values():
            self.assertEqual(t["rows"], 204028)
            self.assertEqual(
                t["known_rows"], sum(v["rows"] for v in t["by_class"].values())
            )
            self.assertEqual(
                t["rows"] - t["known_rows"],
                sum(v["rows"] for v in t["unknown"].values()),
            )
            for u in t["unknown"].values():
                self.assertEqual(
                    u["rows"],
                    sum(u[k] for k in ("ambiguous", "unfamiliar", "benign", "attack")),
                )
        e["inventory"]["stages"]["test"]["CTU-13"]["Bot"] += 1
        with self.assertRaisesRegex(ValueError, "Stage mismatch"):
            render(e, audit)
