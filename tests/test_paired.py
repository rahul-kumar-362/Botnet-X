"""Paired benchmark invariants. The unit suite requires no downloaded records."""

from collections import Counter
from unittest import TestCase

import numpy as np
import pandas as pd

from core.schema import FEATURES
from lab07 import prepare
from training import paired


def raw_chunk():
    row = dict.fromkeys([*prepare.MAP, *prepare.EXTRA], 0)
    row.update(
        {
            "Protocol": 6,
            "Label": "BENIGN",
            "Timestamp": "2017-07-07 12:00:00",
            "Attempted Category": -1,
            "Total Fwd Packet": 3,
            "Flow Duration": 2000000,
            "Flow IAT Min": 500000,
            "Flow IAT Max": 1500000,
            "Fwd IAT Mean": 1000000,
            "Flow IAT Std": 500000,
            "Fwd IAT Std": 500000,
            "ACK Flag Count": 1,
        }
    )
    chunk = pd.DataFrame([row] * 4, index=[40, 41, 42, 43])
    chunk.loc[41, "Attempted Category"] = 0
    chunk.loc[42, "Flow Duration"] = -1
    chunk.loc[43, "ACK Flag Count"] = 3
    return chunk


class PairedTest(TestCase):
    def test_alignment_after_both_filters(self):
        raw = raw_chunk()
        plain = prepare.normalize(raw, 4, Counter())
        both = prepare.normalize(raw, 4, Counter(), paired=True)
        pd.testing.assert_frame_equal(plain, both[plain.columns])
        self.assertEqual(both.source_row.tolist(), [40, 43])
        self.assertEqual(both.ack_cnt.tolist(), [1, 3])
        self.assertEqual(both.iat_std.tolist(), [0.5, 0.5])
        self.assertEqual(both.fwd_iat_std.tolist(), [0.5, 0.5])
        self.assertEqual(
            set(FEATURES), set(prepare.FEATURES) | set(prepare.EXTRA.values())
        )
        self.assertEqual(len(both[FEATURES].columns), 34)
        self.assertNotIn("source_row", FEATURES)

    def test_nonfinite_extension_rejected(self):
        raw = raw_chunk()
        raw["Flow IAT Std"] = np.nan
        with self.assertRaisesRegex(ValueError, "Invalid extra"):
            prepare.normalize(raw, 4, Counter(), paired=True)

    def test_chronology_ties_and_exhaustive_split(self):
        n = len(prepare.KNOWN)
        y = np.tile(np.arange(n), 6)
        day = np.ones(len(y))
        t = np.repeat([1, 2, 5, 4, 4, 7], n)
        ids = {
            "fit": np.arange(n),
            "cal": np.arange(n, 2 * n),
            "known": np.arange(2 * n, 6 * n),
        }
        parts = paired.split_known(y, day, t, ids)
        np.testing.assert_array_equal(t[parts["dev"]], np.full(2 * n, 4))
        self.assertGreater(t[parts["known"]].min(), t[parts["dev"]].max())
        with self.assertRaisesRegex(ValueError, "exactly once"):
            paired.split_known(y, day, t, dict(ids, cal=ids["fit"]))
        with self.assertRaisesRegex(ValueError, "Missing known"):
            paired.split_known(y, day, t * 0, ids)
