"""Development data only: what if withheld target predictions went to review?"""

import argparse
from pathlib import Path

import numpy as np
from threadpoolctl import threadpool_limits

from core import model
from lab07 import prepare
from lab07.generate import load_real
from training import dataset
from training.portable import load


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    folder = parser.parse_args().folder
    x, y, _, _ = load_real(folder / "data")
    x = dataset.project(x, "windows23")
    with np.load(folder / "split.npz", allow_pickle=False) as split:
        np.testing.assert_array_equal(split["labels"], y)
        dev = split["part"] == split["names"].tolist().index("dev")
    bundle = load(folder / "real23", "windows23")
    z, truth = x.loc[dev, bundle["features"]], y[dev]
    with threadpool_limits(limits=2):
        scores = model.gate(bundle, z)
    accepted = np.array([g["cls"] if g["status"] == "known" else -1 for g in scores])
    top = np.argmax([g["proba"] for g in scores], axis=1)
    for name in ("PortScan", "SSH-Patator"):
        k = prepare.KNOWN.index(name)
        port = z.dst_port.to_numpy() == 22 if name == "SSH-Patator" else True
        alert = (accepted == k) & port
        review = (accepted == -1) & (top == k) & port
        positive = truth == k
        print(
            name,
            {
                "attack_rows": int(positive.sum()),
                "alerted_now": int((positive & alert).sum()),
                "recovered_by_review": int((positive & review).sum()),
                "still_missed": int((positive & ~alert & ~review).sum()),
                "extra_reviews_benign": int((review & (truth == 0)).sum()),
                "extra_reviews_other_attacks": int(
                    (review & ~positive & (truth != 0)).sum()
                ),
                "benign_rows": int((truth == 0).sum()),
            },
        )


if __name__ == "__main__":
    main()
