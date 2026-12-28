"""Matched offline evaluation. Outputs only numeric tables and arrays."""

import json
from pathlib import Path
import numpy as np
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.metrics import f1_score
from threadpoolctl import threadpool_limits
from training import dataset, portable
from training.run import counts, score
from .audit import save, sha
from .generate import load_real
from .prepare import LABELS


def export(forest, path, thresholds):
    trees = [m.tree_ for m in forest.estimators_]
    offsets = np.r_[0, np.cumsum([t.node_count for t in trees])]

    def join(k):
        return np.concatenate([getattr(t, k) for t in trees])

    v = join("value")[:, 0]
    np.savez_compressed(
        path,
        starts=offsets[:-1],
        left=join("children_left").astype("i4"),
        right=join("children_right").astype("i4"),
        feature=join("feature").astype("i2"),
        cut=join("threshold"),
        prob=v[:, 0] / v.sum(axis=1),
        limits=thresholds,
    )


def confidence(path, x):
    with np.load(path, allow_pickle=False) as z:
        starts, left, right, feature, cut, prob, limits = [
            z[k]
            for k in ("starts", "left", "right", "feature", "cut", "prob", "limits")
        ]
    a = np.asarray(x, dtype=np.float32)
    conf = np.zeros(len(a))
    for root in starts:
        idx = np.full(len(a), root)
        for _ in range(25):
            m = np.flatnonzero(left[idx] != -1)
            if not len(m):
                break
            node = idx[m]
            idx[m] = root + np.where(
                a[m, feature[node]] <= cut[node], left[node], right[node]
            )
        else:
            raise ValueError("Invalid tree depth")
        conf += prob[idx]
    return conf / len(starts), limits


def guard(x, proto, states, real, aug, conf, limits):
    tcp = np.asarray(proto) == 6
    incomplete = tcp & (
        ((x.bwd_pkts.to_numpy() == 0) & (x.fwd_bytes.to_numpy() == 0))
        | np.isin(states, ["refused", "unanswered"])
    )
    weak = conf < np.where(tcp, limits[0], limits[1])
    blocked = (real == "benign") & (incomplete | (aug != "benign") | weak)
    return np.where(blocked, "unfamiliar", real), blocked


def predict(folder, x, proto, states):
    a, b = [
        score(portable.load(folder / k, "windows23"), x)[0]
        for k in ("real_only", "augmented")
    ]
    conf, limits = confidence(folder / "support.npz", x)
    g, _ = guard(x, proto, states, a, b, conf, limits)
    return {"real_only": a, "augmented": b, "guard": g}


def finish(folder, dest):
    doc = json.loads((dest / "comparison.json").read_text())
    if set(doc["results"]) != {"real_only", "augmented"}:
        raise ValueError("Missing candidate")
    for k, h in doc["files"].items():
        if sha(folder / k) != h:
            raise ValueError("Data mismatch")
    x, y, p, t = load_real(folder)
    x = dataset.project(x, "windows23")
    with threadpool_limits(limits=2):
        print("Extra Trees reference", flush=True)
        model = ExtraTreesClassifier(
            n_estimators=40,
            max_depth=20,
            min_samples_leaf=2,
            random_state=707,
            n_jobs=2,
        ).fit(x[t == 0], y[t == 0])
        pred = model.predict(x[t == 2])
        mask = (t == 1) & (y == 0)
        q = model.predict_proba(x[mask])[:, 0]
        limits = np.array([np.quantile(q[p[mask] == proto], 0.01) for proto in [6, 17]])
        export(model, dest / "support.npz", limits)
        np.testing.assert_allclose(
            confidence(dest / "support.npz", x[mask])[0], q, atol=1e-10
        )
        doc.update(
            format="bx07-training",
            support_sha256=sha(dest / "support.npz"),
            extra_trees=dict(
                trees=40,
                limits=limits.tolist(),
                macro_f1=float(f1_score(y[t == 2], pred, average="macro")),
            ),
        )
        print("Evaluating conservative review policy", flush=True)
        mask = t >= 2
        out = predict(dest, x[mask], p[mask], np.full(mask.sum(), "unknown"))
        g = out["guard"]
        t, y = t[mask], y[mask]
        doc["guard"] = {
            k: counts(g[m])
            for k, m in [
                ("known", t == 2),
                ("known_benign", (t == 2) & (y == 0)),
                ("monday", t == 3),
                ("unseen", t == 4),
            ]
        }
        doc["guard"]["families"] = {
            LABELS[k]: counts(g[y == k]) for k in np.unique(y[t == 4])
        }
        for name in ("real_only", "augmented"):
            for key, part in [("known", 2), ("monday", 3), ("unseen", 4)]:
                if counts(out[name][t == part]) != doc["results"][name]["gate"][key]:
                    raise ValueError("Roundtrip mismatch")
        save(dest / "report.json", doc)
        print("Saved report", dest / "report.json")


if __name__ == "__main__":
    import sys

    finish(*map(Path, sys.argv[1:]))
