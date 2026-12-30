"""Describe known target errors on the frozen development partition only."""

from argparse import ArgumentParser
from pathlib import Path

import numpy as np

from core import model
from lab07.generate import load_real
from training.portable import load


def report(folder):
    x, y, _, _ = load_real(folder / "data")
    with np.load(folder / "split.npz", allow_pickle=False) as split:
        np.testing.assert_array_equal(split["labels"], y)
        dev = split["part"] == split["names"].tolist().index("dev")
    bundle = load(folder / "real23", "windows23")
    names = bundle["class_names"]
    z = x.loc[dev, bundle["features"]]
    truth = y[dev]
    scores = model.gate(bundle, z)
    labels = np.array([g["cls"] if g["status"] == "known" else -1 for g in scores])
    raw = np.argmax([g["proba"] for g in scores], axis=1)
    empty = np.array([s["empty_set"] for s in scores])
    ood = np.array([s["ood_triggered"] for s in scores])
    for name in ("PortScan", "SSH-Patator"):
        k = names.index(name)
        positive = truth == k
        hit = labels == k
        if name == "SSH-Patator":
            hit &= z.dst_port.to_numpy() == 22
        print(
            name,
            {
                "rows": int(positive.sum()),
                "detected": int(sum(positive & hit)),
                "missed": int(sum(positive & ~hit)),
                "false": int(sum(~positive & hit)),
                "withheld": int(sum(positive & (labels == -1))),
                "empty": int(sum(positive & empty)),
                "ood": int(sum(positive & ood)),
                "both": int(sum(positive & empty & ood)),
                "raw_correct_withheld": int(
                    sum(positive & (raw == k) & (labels == -1))
                ),
            },
        )


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("folder", type=Path)
    report(parser.parse_args().folder)
