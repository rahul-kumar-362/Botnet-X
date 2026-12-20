"""Post-fit diagnostics for the seeded test split. No changes to decision thresholds."""

import numpy as np


def test_overlap(known, test, truth, predictions):
    """Exclude test vectors seen in training or calibration, regardless of label.

    The canonical input has a unique RangeIndex and the stratified split
    retains row IDs. Compare all feature values, not just a fingerprint.
    """
    if (
        not known.index.is_unique
        or not test.index.is_unique
        or not known.columns.equals(test.columns)
    ):
        raise ValueError("Expected unique row IDs and identical feature columns")
    reference = known.drop(index=test.index)

    def rows(frame):
        values = np.ascontiguousarray(frame.to_numpy(dtype=np.float64, copy=True))
        values[values == 0] = 0.0
        return values.view(np.dtype((np.void, values.shape[1] * 8))).ravel()

    seen = np.isin(rows(test), rows(reference))
    correct = np.asarray(truth) == np.asarray(predictions)
    return {
        "matched_rows": int(seen.sum()),
        "remaining_rows": int((~seen).sum()),
        "accuracy_without_matches": float(correct[~seen].mean())
        if (~seen).any()
        else None,
    }


def family_results(families, flagged):
    names = np.asarray(families)
    return [
        {
            "name": str(f),
            "rows": int((names == f).sum()),
            "flagged": int(flagged[names == f].sum()),
        }
        for f in np.unique(names)
    ]
