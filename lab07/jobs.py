"""Local CSV export and fresh CPU training from the packaged data."""

import argparse
import json
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path
import numpy as np
import pandas as pd
from .audit import sha
from .probes import read
from .prepare import LABELS, DAYS, KEYS, FEATURES

APP = Path(__file__).resolve().parents[1]


def unpack(out):
    f = APP / "colab/Botnet-X-v07-Data.zip"
    kit = json.loads((APP / "lab07/kit.json").read_text())
    v = json.loads((APP / "assets07/validation.json").read_text())
    if sha(f) != kit["sha256"]:
        raise ValueError(
            "Training archive changed. Extract a fresh copy of the release."
        )
    with zipfile.ZipFile(f) as z:
        if z.namelist() != kit["files"]:
            raise ValueError("Unexpected content")
        for name in ("real.npz", "synthetic.npz", "stress.npz"):
            target = out / name
            with target.open("xb") as h:
                h.write(z.read("assets07/" + name))
            if sha(target) != v["sha256"][name]:
                raise ValueError("Archive integrity error")


def chunks(folder, name, size=25000):
    if name == "stress":
        d = read(folder / "stress.npz")
        d.insert(0, "is_synthetic", 1)
        d.insert(0, "usage", "stress_only")
        for i in range(0, len(d), size):
            yield d.iloc[i : i + size]
        return
    with np.load(folder / (name + ".npz"), allow_pickle=False) as z:
        X = z["X"]
        y = z["y"]
        p = z["protocol"]
        if name == "real":
            part, day = z["part"], z["day"]
        else:
            par, f = z["parent"], z["factor"]
        for i in range(0, len(X), size):
            g = slice(i, i + size)
            meta = dict(protocol=p[g])
            if name == "real":
                meta.update(
                    row_id=np.arange(i, i + len(X[g])),
                    partition=np.array(KEYS)[part[g]],
                    source_day=np.array(DAYS)[day[g]],
                    source_label=np.array(LABELS)[y[g]],
                    is_synthetic=0,
                )
            else:
                meta.update(
                    parent_id=par[g],
                    factor=f[g],
                    proxy_label=np.array(LABELS)[y[g]],
                    usage="training_only",
                    is_synthetic=1,
                )
            yield pd.concat(
                [pd.DataFrame(meta), pd.DataFrame(X[g], columns=FEATURES)], axis=1
            )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("job", choices=["train", "export"])
    job = parser.parse_args().job
    target = (
        APP
        / "research-runs"
        / (job + "-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    )
    print("Output", target, flush=True)
    target.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        unpack(base)
        if job == "train":
            from .fit import run
            from .benchmark import finish
            from .check import run as check

            dest = target / "models"
            run(base, dest, "cpu")
            finish(base, dest)
            check(base, dest)
            print("Candidate folder", dest)
        else:
            for k in ("real", "synthetic", "stress"):
                with (target / (k + ".csv")).open(
                    "x", newline="", encoding="utf8"
                ) as out:
                    for j, frame in enumerate(chunks(base, k)):
                        frame.to_csv(out, index=False, header=j == 0)
                        print(k, min(j * 25000 + len(frame), 10**7), flush=True)


if __name__ == "__main__":
    main()
