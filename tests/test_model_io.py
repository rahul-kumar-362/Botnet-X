import tempfile
import unittest
from pathlib import Path

import joblib
import numpy as np

from core import model
from core.synth import make_dataset


class ModelIOTests(unittest.TestCase):
    def test_native_classifier_round_trip(self):
        X, y, names = make_dataset(60)
        bundle, (test, _) = model.train(X, y, names)
        with tempfile.TemporaryDirectory(prefix="Botnet X ") as tmp:
            path = Path(tmp) / "bundle.pkl"
            model.save(bundle, path)
            raw = joblib.load(path)
            self.assertNotIn("clf", raw)
            self.assertIsInstance(raw["classifier_ubj"], bytes)
            restored = model.load(path)
            np.testing.assert_array_equal(
                bundle["clf"].predict_proba(test),
                restored["clf"].predict_proba(test),
            )
            self.assertEqual(
                model.explain(bundle, test.iloc[:1]),
                model.explain(restored, test.iloc[:1]),
            )
            np.testing.assert_array_equal(
                model.ood_scores(bundle, test)[0],
                model.ood_scores(restored, test)[0],
            )
            # Previous locally created checkpoints remain readable.
            joblib.dump(bundle, path)
            np.testing.assert_array_equal(
                model.load(path)["clf"].predict(test),
                bundle["clf"].predict(test),
            )
