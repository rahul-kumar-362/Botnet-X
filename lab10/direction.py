"""Paired UDP transfer experiment on comparable Zeek-style flow summaries only."""

import argparse, json
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from threadpoolctl import threadpool_limits
from lab07.audit import save, sha
from lab07.external import key
from lab08.transfer import distinct
from lab09.protocol import features, partitions

ROOT = Path(__file__).resolve().parents[1]
COLUMNS = ["port", "seconds", "fp", "bp", "fb", "bb", "target"]


def read(path):
    if path.name == "ton.csv":
        cols = "dst_port duration src_pkts dst_pkts src_ip_bytes dst_ip_bytes label".split()
        d = pd.read_csv(path, usecols=cols + ["missed_bytes", "proto"])
        a = d.loc[(d.proto == "udp") & (d.missed_bytes == 0), cols].copy()
        a.columns = COLUMNS
    else:
        rows = []
        with path.open(encoding="utf8") as f:
            for line in f:
                if line.startswith("#") or not line.strip():
                    continue
                r = line.split()
                if len(r) != 23:
                    raise ValueError("Invalid source width")
                if r[6] != "udp" or r[14] != "0":
                    continue
                y = {"benign": 0, "malicious": 1}.get(r[-2].lower())
                if y is None:
                    continue
                duration = 0 if r[8] == "-" and int(r[16]) + int(r[18]) == 1 else r[8]
                rows.append([r[5], duration, r[16], r[18], r[17], r[19], y])
        a = pd.DataFrame(rows, columns=COLUMNS)
    a = a.apply(pd.to_numeric, errors="coerce").astype("float64")
    counts = a[["port", "fp", "bp", "fb", "bb"]]
    a = a.loc[
        np.isfinite(a).all(axis=1)
        & (counts >= 0).all(axis=1)
        & (counts % 1 == 0).all(axis=1)
        & a.port.between(1, 65535)
        & (a.seconds >= 0)
        & (a.fp > 0)
        & a.target.isin([0, 1])
    ].copy()
    a.seconds = a.seconds.clip(lower=0.001)
    return a.assign(protocol=17, packets=a.fp + a.bp).astype("float32")


def inputs(folder):
    groups = {"IoT-23": [], "ToN-IoT": []}
    for item in json.loads((ROOT / "lab07/flow_sources.json").read_text()):
        name = item["name"]
        if name.startswith("ctu") or name == "cic23.csv":
            continue
        f = folder / name
        if sha(f) != item["sha256"]:
            raise ValueError("Source mismatch")
        groups["ToN-IoT" if name == "ton.csv" else "IoT-23"].append(read(f))
    return {k: pd.concat(v, ignore_index=True) for k, v in groups.items()}


def separate(train, test):
    # Remove overlap at the coarser baseline level before inspecting test labels.
    train = train.assign(id=key(train))
    test = test.assign(id=key(test))
    test = test.loc[~test.id.isin(train.id)]
    fit, cal = partitions(distinct(train))
    return fit, cal.loc[cal.target == 0], distinct(test), test


def design(d, rich):
    v = features(d)
    if not rich:
        return v
    return np.column_stack(
        [
            v,
            d.bp > 0,
            d.bp / d.packets,
            np.log1p(d.fb / d.fp),
            np.log1p(d.bb / d.bp.clip(lower=1)),
            np.log1p(d.fb),
            np.log1p(d.bb),
        ]
    )


def counts(d, s, t):
    mask = s > t
    pos = d.target.to_numpy() == 1
    return dict(
        positive=int(pos.sum()),
        negative=int((~pos).sum()),
        hits=int((pos & mask).sum()),
        false_alarms=int((~pos & mask).sum()),
    )


def run(data):
    results = {}
    for held, test in data.items():
        (other,) = set(data) - {held}
        fit, controls, unique, allrows = separate(data[other], test)
        if fit.target.nunique() != 2 or not len(controls):
            raise ValueError("Unsupported training fold")
        r = dict(
            train_source=other,
            fit=len(fit),
            positive_fit=int(fit.target.sum()),
            calibration=len(controls),
            excluded=len(test) - len(allrows),
        )
        for rich in (False, True):
            m = HistGradientBoostingClassifier(
                max_iter=80,
                max_leaf_nodes=15,
                early_stopping=False,
                class_weight="balanced",
                random_state=1010,
            )
            m.fit(design(fit, rich), fit.target)

            def score(d):
                return m.predict_proba(design(d, rich))[:, 1]

            t = float(np.quantile(score(controls), 0.99, method="higher"))
            r["direction" if rich else "baseline"] = dict(
                threshold=t,
                unique=counts(unique, score(unique), t),
                eligible=counts(allrows, score(allrows), t),
            )
        print(held, r, flush=True)
        results[held] = r
    return dict(format="bx10-direction-v1", deployment=False, results=results)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("sources", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    with threadpool_limits(limits=2):
        save(a.output, run(inputs(a.sources)))
