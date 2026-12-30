"""Fast tests for offline decisions, reproducibility and source checks."""

import contextlib
import io
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

import numpy as np

from lab07 import prepare
from training import baseline, paired


class BaselineTest(TestCase):
    def test_withheld_top_class_gets_no_credit(self):
        bot = prepare.KNOWN.index("Bot")
        y = np.array([bot, bot, bot, 0, 0])
        cats = np.array(["class", "unfamiliar", "ambiguous", "class", "benign"])
        cls = np.array([bot, bot, bot, bot, 0])
        m = baseline.measure(y, cats, cls, y, "known")
        self.assertEqual(
            m["bot"],
            {
                "correct": 1,
                "rows": 3,
                "predicted": 2,
                "precision": 0.5,
                "recall": 1 / 3,
            },
        )
        self.assertEqual(m["benign_inputs"]["class"], 1)
        self.assertEqual(m["raw_accuracy"], 1.0)
        self.assertLess(m["gated_macro_f1"], m["raw_macro_f1"])

    def test_unseen_separate_from_known_labels(self):
        y = np.array([len(prepare.KNOWN)] * 2)
        m = baseline.measure(y, np.array(["unfamiliar", "benign"]), y, y, "unseen")
        self.assertEqual(m["families"][prepare.NEW[0]]["benign"], 1)
        self.assertNotIn("raw_accuracy", m)
        self.assertNotIn("bot", m)

    def test_only_development_scores_determine_choice(self):
        dev = {name: {"gated_macro_f1": 0.91} for name in paired.ORDER}
        dev["core34"]["gated_macro_f1"] = 0.914
        self.assertEqual(baseline.choose(dev), "real23")
        dev["core34"]["gated_macro_f1"] = 0.916
        self.assertEqual(baseline.choose(dev), "core34")
        dev["guard23"]["gated_macro_f1"] = np.nan
        with self.assertRaisesRegex(ValueError, "Non-finite"):
            baseline.choose(dev)

    def test_verify_detects_changed_order_and_decisions(self):
        y = np.array([0, 0])
        a = np.array(["benign", "ambiguous"])
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            np.savez(out / "split.npz", row=np.array([4, 7]))
            m = baseline.measure(y, a, y, y, "monday")
            expected = baseline.evidence(out, m)
            with contextlib.redirect_stdout(io.StringIO()):
                baseline.verify(baseline.evidence(out, m), expected)
            changed = baseline.measure(y, a[::-1], y, y, "monday")
            with self.assertRaisesRegex(ValueError, "decisions"):
                baseline.verify(baseline.evidence(out, changed), expected)
            np.savez(out / "split.npz", row=np.array([7, 4]))
            with self.assertRaisesRegex(ValueError, "Split"):
                baseline.verify(baseline.evidence(out, m), expected)

    def test_bad_source_and_existing_outputs_are_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "other.zip"
            archive.write_bytes(b"invalid")
            out = Path(tmp) / "results"
            argv = ["baseline", "--archive", str(archive), "--out", str(out)]
            with (
                patch("sys.argv", argv),
                patch.object(baseline.restore_sources, "get") as download,
            ):
                for message in ("checksum mismatch", "Output exists"):
                    err = io.StringIO()
                    with contextlib.redirect_stderr(err), self.assertRaises(SystemExit):
                        baseline.main()
                    self.assertIn(message, err.getvalue())
                    if not out.exists():
                        out.mkdir()
                        (out / "keep").write_bytes(b"original")
                    else:
                        self.assertEqual((out / "keep").read_bytes(), b"original")
                download.assert_not_called()
