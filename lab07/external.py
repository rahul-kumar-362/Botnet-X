"""External shift check using four comparable fields. Exports counts and coarse distributions only."""

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from .audit import save, sha
from .generate import load_real
from sklearn.ensemble import HistGradientBoostingClassifier
from threadpoolctl import threadpool_limits

COLS = ["protocol", "port", "seconds", "packets"]


def load(f):
    if f.name.startswith("ctu"):
        d = pd.read_csv(f, usecols=["Dur", "Proto", "Dport", "TotPkts", "Label"])
        label = d.Label.str.extract(
            r"^flow=(?:From|To)-(Normal|Botnet)(?:-|$)", expand=False
        ).map({"Botnet": 1, "Normal": 0})
        # Retain only sources with known direction and explicit originator labels for evaluation.
        label = label.where(d.Label.str.startswith("flow=From-"))
        return pd.DataFrame(
            dict(
                protocol=d.Proto,
                port=d.Dport,
                seconds=d.Dur,
                packets=d.TotPkts,
                target=label,
            )
        )
    if f.name == "ton.csv":
        d = pd.read_csv(
            f,
            usecols=[
                "proto",
                "dst_port",
                "duration",
                "src_pkts",
                "dst_pkts",
                "label",
                "type",
            ],
        )
        if not ((d.type == "normal") == (d.label == 0)).all():
            raise ValueError("ToN label mismatch")
        return pd.DataFrame(
            dict(
                protocol=d.proto,
                port=d.dst_port,
                seconds=d.duration,
                packets=d.src_pkts + d.dst_pkts,
                target=d.label,
            )
        )
    fields = "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state local_orig local_resp missed_bytes history orig_pkts orig_ip_bytes resp_pkts resp_ip_bytes tunnel_parents label".split()
    rows = []
    ok = False
    with f.open(encoding="utf8") as stream:
        for line in stream:
            if line.startswith("#fields"):
                names = line.split()[1:]
                ok = names[:-1] == fields and names[-1] in (
                    "detailed-label",
                    "det_label",
                )
                if not ok:
                    raise ValueError((f.name, names))
            if line.startswith("#") or not line.strip():
                continue
            r = line.split()
            if not ok or len(r) != 23:
                raise ValueError("Unexpected Zeek columns")
            n = int(r[16]) + int(r[18])
            duration = 0 if r[8] == "-" and n == 1 else r[8]
            target = {"benign": 0, "malicious": 1}.get(r[-2].lower())
            rows.append([r[6], r[5], duration, n, target if r[14] == "0" else None])
    return pd.DataFrame(rows, columns=COLS + ["target"])


def key(x):
    return pd.util.hash_pandas_object(
        x[COLS].astype("float32") + np.float32(0), index=False
    ).values


def modelset(folder):
    x, y, p, t = load_real(folder)
    r = pd.DataFrame(
        dict(
            protocol=p,
            port=x.dst_port,
            seconds=x.duration,
            packets=x.fwd_pkts + x.bwd_pkts,
        )
    )
    m = t == 0
    clf = HistGradientBoostingClassifier(
        max_iter=80, max_leaf_nodes=15, random_state=707, early_stopping=False
    ).fit(r.loc[m].astype("float32"), (y[m] > 0).astype(int))
    return clf, set(key(r.loc[m]))


def count(v):
    return {str(k): int(n) for k, n in v.value_counts().items()}


def run(src, folder, out):
    files = json.loads((Path(__file__).parent / "flow_sources.json").read_text())
    summary = {}
    allc = {}
    data = {}
    model, seen = modelset(folder)
    for entry in files:
        name = entry["name"]
        f = src / name
        if sha(f) != entry["sha256"]:
            raise ValueError("Hash mismatch " + name)
        if name == "cic23.csv":
            t = pd.read_csv(f, usecols=["Protocol Type", "Number", "Label"])
            summary[name] = dict(
                rows=len(t),
                labels=count(t.Label),
                protocols=count(t["Protocol Type"]),
                role="Aggregate window protocol mix only. Excluded from model test.",
            )
            continue
        corpus = (
            "CTU-13"
            if name.startswith("ctu")
            else "ToN-IoT" if name.startswith("ton") else "IoT-23"
        )
        d = load(f)
        n = len(d)
        d.protocol = d.protocol.str.lower().map({"tcp": 6, "udp": 17})
        u = d.apply(pd.to_numeric, errors="coerce")
        v = u.loc[
            np.isfinite(u[COLS]).all(axis=1)
            & u.port.between(1, 65535)
            & (u.port % 1 == 0)
            & (u.seconds >= 0)
            & (u.packets >= 1)
            & (u.packets % 1 == 0)
        ].copy()
        v.seconds = v.seconds.clip(lower=0.001)
        stats = dict(
            rows=n,
            usable_measurements=len(v),
            known_label_in_usable=int(v.target.notna().sum()),
            source=corpus,
        )
        summary[name] = stats
        v["id"] = key(v)
        data.setdefault(corpus, []).append(v)
        print(name, n, len(v), flush=True)
    profiles = {}
    for c, sets in data.items():
        x = pd.concat(sets, ignore_index=True)
        profiles[c] = {}
        for proto in [6, 17]:
            # Quantile anchors for hypothetical short flows. Include background only in these unlabelled distributions.
            g = x[
                (x.protocol == proto)
                & (x.seconds < 60)
                & (x.packets.between(2, 128))
                & (x.seconds < 4.8 * (x.packets - 1))
            ]
            if len(g) < 10:
                raise ValueError("Insufficient data for anchors")
            bins = [(2, 2), (3, 5), (6, 12), (13, 32), (33, 128)]
            q = []
            for low, hi in bins:
                b = g[g.packets.between(low, hi)]
                if len(b) >= 10:
                    q.append(
                        dict(
                            count=len(b),
                            n=[
                                int(k)
                                for k in b.packets.quantile(
                                    [0.1, 0.5, 0.9], interpolation="nearest"
                                )
                            ],
                            duration=b.seconds.quantile([0.1, 0.5, 0.9]).tolist(),
                        )
                    )
            profiles[c][proto] = q
        # Distinct-input diagnostic removes conflicts. The per-observation diagnostic keeps all usable labels.
        z = x[x.target.isin([0, 1])].copy()
        z = z[~z.id.isin(seen)]
        score = model.predict(z[COLS].astype("float32")) if len(z) else np.zeros(0)

        def metrics(a, pred):
            return dict(
                rows=len(a),
                positive=int(a.target.sum()),
                negative=int((a.target == 0).sum()),
                tp=int(((a.target == 1) & (pred == 1)).sum()),
                fp=int(((a.target == 0) & (pred == 1)).sum()),
                tn=int(((a.target == 0) & (pred == 0)).sum()),
                fn=int(((a.target == 1) & (pred == 0)).sum()),
            )

        conflicts = z.groupby("id").target.nunique()
        clean = z[~z.id.isin(conflicts.index[conflicts > 1])].drop_duplicates("id")
        alt = (
            model.predict(clean[COLS].astype("float32")) if len(clean) else np.zeros(0)
        )
        allc[c] = dict(
            available_rows=sum(len(s) for s in sets),
            unscored_no_label_or_incomplete=int(x.target.isna().sum()),
            removed_train_matches=int(x.target.notna().sum() - len(z)),
            per_observation=metrics(z, score),
            distinct_unambiguous_inputs=metrics(clean, alt),
        )
    census = summary["cic23.csv"]["protocols"]
    profiles["tcp_fraction_of_6_or_17"] = census["6"] / (census["6"] + census["17"])
    save(out / "anchors.json", profiles)
    save(
        out / "external_report.json",
        dict(
            files=summary,
            transfer=allc,
            features=COLS,
            scope="A separate four-feature binary model learned only from corrected CIC training data. Labels and collection methods differ across sources. No v0.6 accuracy inference. Unknown CTU background excluded from scoring.",
        ),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("sources", type=Path)
    parser.add_argument("folder", type=Path)
    parser.add_argument("out", type=Path)
    a = parser.parse_args()
    with threadpool_limits(limits=2):
        run(a.sources, a.folder, a.out)
