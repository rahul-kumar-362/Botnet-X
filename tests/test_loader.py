import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pandas as pd
import numpy as np
from core.loader import _sample_file, _transform_raw_df, _clean_label, DEFAULT_CAPS
from core.schema import CIC_COLUMN_MAP


class SampleTests(unittest.TestCase):
    def test_stratified_sample_matches_full_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.csv"
            labels = [
                "BENIGN",
                "Bot",
                "Web Attack \ufffd XSS",
                "Bot",
                "BENIGN",
                "BENIGN",
                "BENIGN",
                "Bot",
                "BENIGN",
            ]
            raw = pd.DataFrame(
                {
                    " " + key: np.arange(len(labels)) + 10
                    for key in CIC_COLUMN_MAP.values()
                }
            )
            raw["unused"] = "not a feature"
            raw[" Label"] = labels
            raw.to_csv(path, index=False)
            raw[" Label"] = _clean_label(raw[" Label"])
            with patch.dict(DEFAULT_CAPS, {"BENIGN": 3}):
                groups = [
                    g.sample(3, random_state=42) if name == "BENIGN" else g
                    for name, g in raw.groupby(" Label")
                ]
                expected, truth = _transform_raw_df(
                    pd.concat(groups, ignore_index=True)
                )
                for size in [1, 3, 20]:
                    observed, y = _sample_file(path, 42, chunk_size=size)
                    pd.testing.assert_frame_equal(observed, expected)
                    np.testing.assert_array_equal(y, truth)
                    self.assertIn("Web Attack - XSS", y)

    def test_overlap_is_label_independent_and_handles_empty_remainder(self):
        from core.audit import test_overlap as audit

        x = pd.DataFrame({"a": [1, 2, 1, 3], "b": [0.0, 5.0, -0.0, 0.0]})
        stats = audit(x, x.iloc[[2, 3]], [1, 1], [1, 0])
        self.assertEqual(
            stats, dict(matched_rows=1, remaining_rows=1, accuracy_without_matches=0.0)
        )
        self.assertIsNone(audit(x, x.iloc[[2]], [1], [0])["accuracy_without_matches"])
