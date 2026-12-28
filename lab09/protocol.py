"""Per-transport learners, with a cutoff set solely by held-back training negatives.
Produces aggregate counts. No model or private session data is used at runtime.
"""

import argparse
import json
from pathlib import Path
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from threadpoolctl import threadpool_limits
from lab07.audit import save
from lab08.transfer import BASE, sources, split

CHANNELS = {"TCP": 6, "UDP": 17}
QUANTILE = 0.99


def features(d):
    sec = d.seconds.to_numpy(dtype=np.float64)
    count = d.packets.to_numpy(dtype=np.float64)
    port = d.port.to_numpy()
    return np.column_stack(
        [
            port,
            np.log(sec),
            np.log(count),
            np.log(count / sec),
            count == 1,
            port >= 49152,
        ]
    )


def partitions(d):
    mask = d.id % 5 == 0
    return d.loc[~mask], d.loc[mask]


def train_protocol(d):
    fit, cal = partitions(d)
    controls = cal.loc[cal.target == 0]
    stats = dict(
        training=len(fit),
        positives=int(fit.target.sum()),
        calibration=len(controls),
        cutoff=None,
    )
    if fit.target.nunique() != 2 or not len(controls):
        return stats, None
    # Balance classes inside each source, then give each source the same total mass.
    freq = fit.groupby(["source", "target"]).target.transform("size")
    levels = fit.groupby("source").target.transform("nunique")
    w = len(fit) / (fit.source.nunique() * freq * levels)
    model = HistGradientBoostingClassifier(
        max_iter=80,
        max_leaf_nodes=15,
        min_samples_leaf=20,
        random_state=909,
        early_stopping=False,
    )
    model.fit(features(fit), fit.target, sample_weight=w.to_numpy())
    cutoffs = {
        k: float(
            np.quantile(
                model.predict_proba(features(sub))[:, 1], QUANTILE, method="higher"
            )
        )
        for k, sub in controls.groupby("source")
    }
    stats["cutoff"] = max(cutoffs.values())
    stats["controls"] = {k: len(sub) for k, sub in controls.groupby("source")}
    return stats, model


def assess(model, cutoff, d):
    pos = d.target.to_numpy() == 1
    out = dict(
        positive=int(pos.sum()),
        negative=int((~pos).sum()),
        detected=None,
        false_alarms=None,
    )
    if model is not None:
        decision = (
            model.predict_proba(features(d))[:, 1] > cutoff
            if len(d)
            else np.zeros(0, dtype=bool)
        )
        out.update(
            detected=int((decision & pos).sum()),
            false_alarms=int((decision & ~pos).sum()),
        )
    return out


def study(frames, reference):
    out = {}
    for held in sorted(set(frames) - {BASE}):
        training, test, distinct = split(frames, held)
        out[held] = {}
        for protocol, code in CHANNELS.items():
            meta, model = train_protocol(training.loc[training.protocol == code])
            row = {"fit": meta}
            for name, view in [("unique", distinct), ("observations", test)]:
                before = reference["results"][held]["pooled"][name][protocol]
                after = assess(model, meta["cutoff"], view.loc[view.protocol == code])
                if any(before[k] != after[k] for k in ("positive", "negative")):
                    raise ValueError("Control denominators changed")
                row[name] = dict(pooled=before, protocol=after)
            out[held][protocol] = row
            print(held, protocol, row["unique"], flush=True)
    return dict(format="bx09-protocol-v1", quantile=QUANTILE, results=out)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("sources", "kit", "output"):
        p.add_argument(name, type=Path)
    args = p.parse_args()
    ref = json.loads(
        (Path(__file__).resolve().parents[1] / "lab08/transfer.json").read_text()
    )
    with threadpool_limits(limits=2):
        result = study(sources(args.sources, args.kit), ref)
    save(args.output, result)
