"""Offline leave-one-corpus-out study. Never used on the capture path."""

import argparse
import json
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from threadpoolctl import threadpool_limits
from lab07.audit import sha, save
from lab07.generate import load_real
from lab07.external import COLS, key, load

ROOT = Path(__file__).resolve().parents[1]
BASE = "CIC-IDS-2017"


def normalize(d):
    d = d.copy()
    d.protocol = d.protocol.str.lower().map({"tcp": 6, "udp": 17})
    u = d.apply(pd.to_numeric, errors="coerce")
    v = u.loc[
        np.isfinite(u[COLS]).all(axis=1)
        & u.port.between(1, 65535)
        & (u.port % 1 == 0)
        & (u.seconds >= 0)
        & (u.packets >= 1)
        & (u.packets % 1 == 0)
        & u.target.isin([0, 1])
    ].copy()
    v.seconds = v.seconds.clip(lower=0.001)
    return v


def sources(src, kit):
    manifest = json.loads((ROOT / "lab07/flow_sources.json").read_text())
    expected = json.loads((ROOT / "assets07/validation.json").read_text())["sha256"]
    if sha(kit / "real.npz") != expected["real.npz"]:
        raise ValueError("Real data checksum mismatch")
    x, y, p, part = load_real(kit)
    data = {
        BASE: [
            pd.DataFrame(
                dict(
                    protocol=p,
                    port=x.dst_port,
                    seconds=x.duration,
                    packets=x.fwd_pkts + x.bwd_pkts,
                    target=(y > 0).astype(int),
                )
            ).loc[part == 0]
        ]
    }
    for item in manifest:
        f = src / item["name"]
        if f.name == "cic23.csv":
            continue
        if sha(f) != item["sha256"]:
            raise ValueError("Source changed: " + f.name)
        tag = (
            "CTU-13"
            if f.name.startswith("ctu")
            else "ToN-IoT"
            if f.name == "ton.csv"
            else "IoT-23"
        )
        data.setdefault(tag, []).append(normalize(load(f)))
    return {
        name: pd.concat(parts, ignore_index=True).astype("float32").assign(source=name)
        for name, parts in data.items()
    }


def distinct(frame):
    counts = frame.groupby("id").target.nunique()
    return frame[~frame.id.isin(counts[counts > 1].index)].drop_duplicates("id").copy()


def split(frames, held):
    if held == BASE or held not in frames:
        raise ValueError("Unknown test source")
    train = pd.concat([v for k, v in frames.items() if k != held], ignore_index=True)
    test = frames[held].copy()
    train["id"], test["id"] = key(train), key(test)
    # Remove even matches to discarded conflicting training rows, in both arms.
    test = test.loc[~test.id.isin(train.id)].copy()
    return distinct(train), test, distinct(test)


def fit(d):
    # Equal total weight per source. Same capacity, features and cutoff in both arms.
    w = len(d) / (d.source.nunique() * d.groupby("source").source.transform("size"))
    return HistGradientBoostingClassifier(
        max_iter=80, max_leaf_nodes=15, random_state=808, early_stopping=False
    ).fit(d[COLS], d.target, sample_weight=w.to_numpy())


def evaluate(model, d):
    scores = model.predict_proba(d[COLS])[:, 1] if len(d) else np.array([])
    y = d.target.to_numpy()
    out = {}
    for name, mask in [
        ("All", np.ones(len(y), bool)),
        ("TCP", d.protocol.to_numpy() == 6),
        ("UDP", d.protocol.to_numpy() == 17),
    ]:
        pos = (y == 1) & mask
        neg = (y == 0) & mask
        out[name] = dict(
            positive=int(pos.sum()),
            negative=int(neg.sum()),
            detected=int((pos & (scores >= 0.5)).sum()),
            false_alarms=int((neg & (scores >= 0.5)).sum()),
        )
    return out


def study(frames):
    result = {}
    for held in sorted(set(frames) - {BASE}):
        train, test, unique = split(frames, held)
        result[held] = dict(
            labelled=len(frames[held]),
            excluded=len(frames[held]) - len(test),
            rows=len(test),
            distinct=len(unique),
        )
        for name, sub in [
            ("single", train.loc[train.source == BASE]),
            ("pooled", train),
        ]:
            model = fit(sub)
            result[held][name] = dict(
                fit={str(k): int(v) for k, v in sub.source.value_counts().items()},
                observations=evaluate(model, test),
                unique=evaluate(model, unique),
            )
        print(held, result[held], flush=True)
    return dict(format="bx08-transfer-v1", features=COLS, cutoff=0.5, results=result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", type=Path)
    parser.add_argument("kit", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with threadpool_limits(limits=2):
        report = study(sources(args.sources, args.kit))
    save(args.output, report)
