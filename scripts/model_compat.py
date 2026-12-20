"""Cross-platform check using only synthetic model and input data."""
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from core import model
from core.synth import make_dataset


ROOT = Path("compat-fixture")


def export():
    X, y, names = make_dataset(60)
    bundle, (test, _) = model.train(X, y, names)
    ROOT.mkdir(exist_ok=True)
    model.save(bundle, ROOT / "bundle.pkl")
    np.savez(
        ROOT / "expected.npz",
        X=test.to_numpy(),
        probabilities=bundle["clf"].predict_proba(test),
        ood=model.ood_scores(bundle, test)[0],
        shap=list(model.explain(bundle, test.iloc[:1])[1].values()),
    )


def verify():
    bundle = model.load(ROOT / "bundle.pkl")
    with np.load(ROOT / "expected.npz", allow_pickle=False) as expected:
        rows = pd.DataFrame(expected["X"], columns=bundle["features"])
        np.testing.assert_allclose(
            bundle["clf"].predict_proba(rows), expected["probabilities"], rtol=1e-5
        )
        np.testing.assert_allclose(
            model.ood_scores(bundle, rows)[0], expected["ood"], atol=1e-6
        )
        np.testing.assert_allclose(
            list(model.explain(bundle, rows.iloc[:1])[1].values()),
            expected["shap"], rtol=1e-5, atol=1e-6
        )


if __name__ == "__main__":
    {"export": export, "verify": verify}[sys.argv[1]]()
