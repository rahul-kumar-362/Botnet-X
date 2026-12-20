"""
Synthetic flow generator for explicitly selected research runs.
Produces flows aligned with the 34-feature canonical schema in core/schema.py.
"""

import numpy as np
import pandas as pd
from core.schema import FEATURES

CLASS_NAMES = ["benign", "dos_flood", "port_scan", "botnet_irc", "botnet_http"]
UNSEEN_FAMILY = "botnet_p2p"


def _finish(d, rng):
    n = len(d["duration"])
    d["duration"] = np.clip(d["duration"], 0.001, None)
    for k in ("fwd_pkts", "bwd_pkts", "syn_cnt", "rst_cnt"):
        d[k] = np.clip(np.round(d[k]), 0, None)
    d["fwd_pkts"] = np.clip(d["fwd_pkts"], 1, None)
    d["fwd_bytes"] = np.clip(d["fwd_bytes"], 40, None)
    d["bwd_bytes"] = np.clip(d["bwd_bytes"], 0, None)
    d["iat_mean"] = np.clip(d["iat_mean"], 0, None)
    d["iat_std"] = np.clip(d["iat_std"], 0, None)
    tot = d["fwd_pkts"] + d["bwd_pkts"]
    d["pkt_rate"] = tot / d["duration"]
    d["byte_rate"] = (d["fwd_bytes"] + d["bwd_bytes"]) / d["duration"]
    d["avg_pkt_size"] = (d["fwd_bytes"] + d["bwd_bytes"]) / tot
    d["bytes_ratio"] = d["fwd_bytes"] / (d["bwd_bytes"] + 1.0)

    fwd_mean = d["fwd_bytes"] / d["fwd_pkts"]
    bwd_mean = np.where(
        d["bwd_pkts"] > 0, d["bwd_bytes"] / np.maximum(d["bwd_pkts"], 1), 0.0
    )
    d["fwd_pkt_mean"] = fwd_mean
    d["fwd_pkt_max"] = fwd_mean * rng.uniform(1.0, 1.8, n)
    d["fwd_pkt_min"] = fwd_mean * rng.uniform(0.3, 0.9, n)
    d["fwd_pkt_std"] = fwd_mean * rng.uniform(0.1, 0.5, n)
    d["bwd_pkt_mean"] = bwd_mean
    d["bwd_pkt_max"] = bwd_mean * rng.uniform(1.0, 1.9, n)
    d["bwd_pkt_min"] = bwd_mean * rng.uniform(0.2, 0.8, n)
    d["bwd_pkt_std"] = bwd_mean * rng.uniform(0.1, 0.5, n)
    d["iat_max"] = d["iat_mean"] + 2.0 * d["iat_std"]
    d["iat_min"] = np.clip(d["iat_mean"] * 0.1, 0, None)
    d["fwd_iat_mean"] = d["iat_mean"] * 1.2
    d["fwd_iat_std"] = d["iat_std"] * 1.1
    d["bwd_iat_mean"] = np.where(d["bwd_pkts"] > 1, d["iat_mean"] * 1.2, 0.0)
    d["bwd_iat_std"] = np.where(d["bwd_pkts"] > 1, d["iat_std"] * 1.1, 0.0)
    d["fin_cnt"] = rng.binomial(1, 0.3, n)
    d["psh_cnt"] = rng.binomial(2, 0.4, n)
    d["ack_cnt"] = np.where(d["bwd_pkts"] > 0, 1, 0)
    d["urg_cnt"] = np.zeros(n)
    d["init_win_fwd"] = rng.choice([8192, 29200, 64240], n)
    d["init_win_bwd"] = np.where(d["bwd_pkts"] > 0, rng.choice([237, 29200], n), -1)
    return pd.DataFrame(d)[FEATURES]


def gen(family, n, rng=None):
    rng = rng or np.random.default_rng()
    r = rng
    if family == "benign":
        port = r.choice(
            [80, 443, 53, 22, 25, 8080, 993],
            n,
            p=[0.3, 0.4, 0.15, 0.04, 0.03, 0.05, 0.03],
        )
        d = dict(
            duration=r.lognormal(1.2, 1.1, n),
            fwd_pkts=r.lognormal(2.5, 1, n),
            bwd_pkts=r.lognormal(2.8, 1, n),
            fwd_bytes=r.lognormal(6.5, 1.3, n),
            bwd_bytes=r.lognormal(8, 1.6, n),
            iat_mean=r.lognormal(-1.5, 1, n),
            iat_std=r.lognormal(-1.2, 1, n),
            syn_cnt=r.integers(1, 3, n),
            rst_cnt=r.binomial(1, 0.05, n),
            dst_port=port,
        )
    elif family == "dos_flood":
        d = dict(
            duration=r.uniform(0.5, 8, n),
            fwd_pkts=r.lognormal(6.3, 0.6, n),
            bwd_pkts=r.binomial(3, 0.2, n),
            fwd_bytes=r.lognormal(8.3, 0.6, n),
            bwd_bytes=r.lognormal(3, 1, n),
            iat_mean=r.lognormal(-6, 0.6, n),
            iat_std=r.lognormal(-6.5, 0.7, n),
            syn_cnt=r.lognormal(5.2, 0.6, n),
            rst_cnt=r.binomial(2, 0.2, n),
            dst_port=r.choice([80, 443, 53], n),
        )
    elif family == "port_scan":
        d = dict(
            duration=r.lognormal(-2.5, 0.8, n),
            fwd_pkts=r.integers(1, 4, n),
            bwd_pkts=r.binomial(1, 0.5, n),
            fwd_bytes=r.normal(60, 15, n),
            bwd_bytes=r.normal(40, 20, n) * r.binomial(1, 0.5, n),
            iat_mean=r.lognormal(-4, 0.8, n),
            iat_std=r.lognormal(-5, 0.8, n),
            syn_cnt=np.ones(n),
            rst_cnt=r.binomial(1, 0.7, n),
            dst_port=r.integers(1, 65000, n),
        )
    elif family == "botnet_irc":
        d = dict(
            duration=r.uniform(30, 600, n),
            fwd_pkts=r.normal(60, 20, n),
            bwd_pkts=r.normal(70, 20, n),
            fwd_bytes=r.normal(4500, 1500, n),
            bwd_bytes=r.normal(6000, 2000, n),
            iat_mean=r.normal(5, 1.5, n),
            iat_std=r.lognormal(-0.5, 0.5, n),
            syn_cnt=np.ones(n),
            rst_cnt=r.binomial(1, 0.03, n),
            dst_port=r.choice([6667, 6697, 8080], n),
        )
    elif family == "botnet_http":
        d = dict(
            duration=r.uniform(0.3, 3, n),
            fwd_pkts=r.integers(4, 12, n),
            bwd_pkts=r.integers(3, 10, n),
            fwd_bytes=r.normal(520, 130, n),
            bwd_bytes=r.normal(1400, 500, n),
            iat_mean=r.normal(0.15, 0.05, n),
            iat_std=r.lognormal(-4, 0.5, n),
            syn_cnt=np.ones(n),
            rst_cnt=r.binomial(1, 0.02, n),
            dst_port=r.choice([80, 443, 8080], n, p=[0.5, 0.3, 0.2]),
        )
    elif family == UNSEEN_FAMILY:
        d = dict(
            duration=r.uniform(2, 25, n),
            fwd_pkts=r.normal(25, 8, n),
            bwd_pkts=r.normal(8, 4, n),
            fwd_bytes=r.normal(2200, 600, n),
            bwd_bytes=r.normal(500, 250, n),
            iat_mean=r.normal(0.9, 0.25, n),
            iat_std=r.normal(0.9, 0.3, n),
            syn_cnt=np.zeros(n),
            rst_cnt=r.binomial(1, 0.1, n),
            dst_port=r.integers(10000, 60000, n),
        )
    else:
        raise ValueError(family)
    return _finish(d, r)


def make_dataset(n_per_class=3000, seed=7, include_unseen=False):
    rng = np.random.default_rng(seed)
    fams = CLASS_NAMES + ([UNSEEN_FAMILY] if include_unseen else [])
    frames, labels = [], []
    for i, f in enumerate(fams):
        n = n_per_class * (3 if f == "benign" else 1)
        frames.append(gen(f, n, rng))
        labels += [i] * n
    X = pd.concat(frames, ignore_index=True)
    return X, np.array(labels), fams
