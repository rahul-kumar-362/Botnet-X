"""Deterministic, offline flow statistics. No packet construction, payloads, hosts or sockets."""

import argparse
import json
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd
from .audit import save
from core.schema import FEATURES as ALL
from .prepare import FEATURES, validate
from .summary import _empty_flow, summarize

SOURCES = ["CTU-13", "IoT-23", "ToN-IoT"]
# Only aggregate counts from the user's 2,000-row comparison.
MIX = {"unanswered": 879, "partial": 634, "responded": 178, "datagram": 309}


def interpolate(rng, q):
    return np.interp(rng.random(), [0, 0.5, 1], q)


def row(rng, anchors, src, state):
    tcp = state != "datagram"
    f = _empty_flow()
    f["proto"] = "TCP" if tcp else "UDP"
    f["dport"] = int(
        rng.choice(
            [443, 80, 8443, 993, 8080, 5228, 8883]
            if tcp
            else [53, 123, 443, 5353, 3478]
        )
    )
    if tcp:
        f["win_fwd"] = int(rng.integers(512, 65536))
        f["first_flags"] = 16 if state == "partial" else 2
        f["initial_syn"] = state != "partial"
    if state == "unanswered":
        n = int(rng.integers(1, 5))
        f["syn"] = n
        dirs = np.ones(n, bool)
        sizes = np.zeros(n, int)
        gaps = rng.uniform(0.35, 4.7, n - 1)
        origin = "assumed"
    elif state == "refused":
        n = 2
        dirs = np.array([True, False])
        sizes = np.zeros(n, int)
        gaps = [rng.uniform(0.001, 0.4)]
        f.update(syn=1, rst=1, ack=1, reverse_rst=True)
        origin = "assumed"
    else:
        bins = anchors[src]["6" if tcp else "17"]
        weights = np.array([b["count"] for b in bins], float)
        a = bins[rng.choice(len(bins), p=weights / weights.sum())]
        n = max(3 if state == "responded" else 2, round(interpolate(rng, a["n"])))
        duration = np.exp(interpolate(rng, np.log(a["duration"]))) * rng.uniform(
            0.85, 1.15
        )
        duration = np.clip(duration, 0.001, min(59.0, (n - 1) * 4.5))
        weights = rng.lognormal(0, 0.7, n - 1)
        gaps = weights * duration / weights.sum()
        if gaps.max() > 4.98:
            # Convex shrinkage toward equal gaps preserves the total and enforces the idle bound.
            avg = duration / (n - 1)
            gaps = avg + (gaps - avg) * ((4.98 - avg) / (gaps.max() - avg))
        dirs = rng.random(n) < rng.uniform(0.2, 0.8)
        dirs[0] = True
        sizes = np.clip(
            np.rint(rng.lognormal(rng.uniform(4, 6.5), 0.85, n)), 1, 1450
        ).astype(int)
        if tcp:
            sizes[rng.random(n) < 0.30] = 0
            if state == "responded":
                f.update(syn=2, reverse_syn_ack=True)
                dirs[:3] = [True, False, True]
                sizes[:3] = 0
            f["ack"] = n - int(state == "responded")
            f["psh"] = int((sizes > 0).sum())
            if state == "partial" and sizes[0] > 0:
                f["first_flags"] = 24
        origin = src
    if tcp and (~dirs).any():
        f["win_bwd"] = 0 if state == "refused" else int(rng.integers(1, 65536))
    times = np.r_[0.0, np.cumsum(gaps)]
    f.update(
        t=times.tolist(),
        ft=times[dirs].tolist(),
        bt=times[~dirs].tolist(),
        f_lens=sizes[dirs].tolist(),
        b_lens=sizes[~dirs].tolist(),
    )
    z = summarize(f, "idle")
    if z["capture_state"] != state:
        raise ValueError(state)
    return dict(
        is_synthetic=1,
        usage="stress_only",
        reference=origin,
        protocol=6 if tcp else 17,
        capture_state=state,
        **z["features"],
    )


def write(data, path):
    np.savez_compressed(
        path,
        X=data[ALL].to_numpy("float64"),
        features=ALL,
        protocol=data.protocol.to_numpy("uint8"),
        capture_state=data.capture_state.to_numpy(str),
        batch=data.batch.to_numpy(str),
        reference=data.reference.to_numpy(str),
        usage="stress_only",
        is_synthetic=np.ones(len(data), bool),
    )


def read(path):
    with np.load(path, allow_pickle=False) as z:
        if (
            z["features"].tolist() != ALL
            or z["usage"].item() != "stress_only"
            or not z["is_synthetic"].all()
        ):
            raise ValueError("Stress provenance")
        a = pd.DataFrame(z["X"], columns=ALL)
        for k in ("protocol", "capture_state", "batch", "reference"):
            a[k] = z[k]
        return a


def draft(path):
    rng = np.random.default_rng(723)
    anchors = json.loads(Path(__file__).with_name("anchors.json").read_text())
    rows = []

    def add(group, state, i):
        rows.append(dict(batch=group, **row(rng, anchors, SOURCES[i % 3], state)))

    for k, n in MIX.items():
        for i in range(n):
            add("diagnostic_mix", k, i)
    for state in [*MIX, "refused"]:
        for i in range(12000):
            add("balanced", state, i)
    cut = round(38000 * anchors["tcp_fraction_of_6_or_17"])
    for i in range(38000):
        add(
            "protocol_mix",
            ("partial" if i % 2 else "responded") if i < cut else "datagram",
            i,
        )
    write(
        pd.DataFrame(rows).sample(frac=1, random_state=722).reset_index(drop=True), path
    )


def finalize(path, out):
    from .generate import load_real
    from .prepare import hashes

    x = read(path)
    real, *_ = load_real(out)
    with np.load(out / "synthetic.npz", allow_pickle=False) as z:
        exclude = np.r_[hashes(real), hashes(pd.DataFrame(z["X"], columns=FEATURES))]
    rng = np.random.default_rng(724)
    anchors = json.loads(Path(__file__).with_name("anchors.json").read_text())
    count = 0
    for r in range(40):
        h = hashes(x)
        dup = pd.Series(h).duplicated().values
        overlap = np.isin(h, exclude)
        if not r:
            initial = dict(
                initial_shared_distinct=int(len(np.unique(h))),
                initial_shared_overlaps=int(overlap.sum()),
            )
        ii = np.flatnonzero(dup | overlap)
        if not len(ii):
            break
        count += len(ii)
        redraw = pd.DataFrame(
            [row(rng, anchors, x.reference.at[j], x.capture_state.at[j]) for j in ii]
        )
        for col in ["protocol", "capture_state", "reference", *ALL]:
            x.loc[ii, col] = redraw[col].to_numpy()
    else:
        raise ValueError("Could not draw unique inputs")
    if not validate(x[FEATURES], x.protocol).all() or len(x) != 100000:
        raise ValueError("Simulation invalid")
    write(x, out / "stress.npz")
    save(
        out / "stress_design.json",
        dict(
            rows=len(x),
            states=dict(Counter(x.capture_state)),
            sources=dict(Counter(x.reference)),
            v06_counts=MIX,
            unique_inputs=len(np.unique(h)),
            redraws=count,
            **initial,
            meaning="Hypothetical metadata under assumed state templates. No threat labels. Within-state redraws for diversity alter relative frequencies of short cases.",
        ),
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("folder", type=Path)
    p.add_argument("--draft", type=Path)
    a = p.parse_args()
    if a.draft:
        finalize(a.draft, a.folder)
    else:
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            q = Path(tmp) / "scratch.npz"
            draft(q)
            finalize(q, a.folder)
