"""Prepare the reduced CIC-IDS-2017 research sample. Only numeric features leave the builder."""

import argparse
import zipfile
from collections import Counter
from pathlib import Path

import numpy as np
import pandas as pd

from core.schema import CIC_COLUMN_MAP, CIC_TIME_COLS
from core.schema import FEATURES as CORE_FEATURES
from training.dataset import project

from .audit import save, sha

URL = "https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip"
FEATURES = [
    "dst_port",
    "duration",
    "fwd_pkts",
    "bwd_pkts",
    "fwd_bytes",
    "bwd_bytes",
    "fwd_pkt_max",
    "fwd_pkt_min",
    "fwd_pkt_mean",
    "bwd_pkt_max",
    "bwd_pkt_min",
    "bwd_pkt_mean",
    "pkt_rate",
    "byte_rate",
    "iat_mean",
    "iat_max",
    "iat_min",
    "fwd_iat_mean",
    "bwd_iat_mean",
    "avg_pkt_size",
    "bytes_ratio",
    "init_win_fwd",
    "init_win_bwd",
]
KNOWN = [
    "BENIGN",
    "Bot",
    "DDoS",
    "DoS GoldenEye",
    "DoS Hulk",
    "FTP-Patator",
    "PortScan",
    "SSH-Patator",
]
NEW = [
    "Web Attack - Brute Force",
    "Web Attack - XSS",
    "Web Attack - SQL Injection",
    "DoS Slowloris",
    "DoS Slowhttptest",
    "Infiltration",
    "Heartbleed",
    "Infiltration - Portscan",
]
LABELS = KNOWN + NEW
DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday"]
KEYS = ["train", "calibration", "known", "monday", "unseen"]
MAP = dict(
    zip(
        [
            "Dst Port",
            "Flow Duration",
            "Total Fwd Packet",
            "Total Bwd packets",
            "Total Length of Fwd Packet",
            "Total Length of Bwd Packet",
            "Fwd Packet Length Max",
            "Fwd Packet Length Min",
            "Bwd Packet Length Max",
            "Bwd Packet Length Min",
            "Flow IAT Max",
            "Flow IAT Min",
            "Fwd IAT Mean",
            "Bwd IAT Mean",
            "FWD Init Win Bytes",
            "Bwd Init Win Bytes",
        ],
        [FEATURES[i] for i in [0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 15, 16, 17, 18, 21, 22]],
        strict=True,
    )
)


def derived(d):
    n = d.fwd_pkts + d.bwd_pkts
    vol = d.fwd_bytes + d.bwd_bytes
    d["iat_mean"] = d.duration / (n - 1).clip(lower=1)
    d["duration"] = d.duration.clip(lower=0.001)
    d["avg_pkt_size"] = vol / n
    d["bytes_ratio"] = d.fwd_bytes / (1 + d.bwd_bytes)
    d["pkt_rate"] = n / d.duration
    d["byte_rate"] = vol / d.duration
    for s in ("fwd", "bwd"):
        d[s + "_pkt_mean"] = d[s + "_bytes"] / d[s + "_pkts"].clip(lower=1)
    return d


def hashes(df):
    return pd.util.hash_pandas_object(
        project(df, "shared21").astype("float32") + np.float32(0), index=False
    ).to_numpy()


def validate(x, proto):
    # Basic consistency constraints on all 23 Botnet-X inputs. Work in float64.
    p = np.asarray(proto)
    v = x[FEATURES].to_numpy(dtype="float64")
    ok = np.isfinite(v).all(axis=1) & (v[:, :21] >= 0).all(axis=1) & np.isin(p, [6, 17])
    n = x.fwd_pkts + x.bwd_pkts
    ok &= (x.fwd_pkts >= 1) & x.dst_port.between(0, 65535) & (x.duration >= 0.001)
    ok &= (v[:, [0, 2, 3, 4, 5, 6, 7, 9, 10, 21, 22]] % 1 == 0).all(axis=1)
    ok &= (x.iat_min <= x.iat_mean + 1e-10) & (x.iat_max + 1e-10 >= x.iat_mean)
    ok &= np.isclose(
        np.maximum(0.001, x.iat_mean * (n - 1)), x.duration, rtol=2e-6, atol=1e-10
    )
    ok &= (x.iat_max <= x.duration + 1e-9) & ((n > 1) | (x.iat_max == 0))
    for s in ("fwd", "bwd"):
        a = x[s + "_pkts"]
        b = x[s + "_bytes"]
        lo = x[s + "_pkt_min"]
        hi = x[s + "_pkt_max"]
        t = x[s + "_iat_mean"]
        ok &= (
            (lo <= hi)
            & (hi <= 65535)
            & (b >= hi + lo * (a - 1))
            & (b <= lo + hi * (a - 1))
        )
        ok &= (
            ((a > 0) | ((b == 0) & (hi == 0) & (lo == 0)))
            & ((a > 1) | (t == 0))
            & (t * (a - 1) <= x.duration + 1e-8)
        )
        win = x["init_win_" + s]
        ok &= np.where((p == 17) | (a == 0), win == -1, win.between(0, 65535))
        ok &= np.isclose(x[s + "_pkt_mean"], b / a.clip(lower=1))
    for k, y in [
        ("pkt_rate", n / x.duration),
        ("byte_rate", (x.fwd_bytes + x.bwd_bytes) / x.duration),
        ("avg_pkt_size", (x.fwd_bytes + x.bwd_bytes) / n),
        ("bytes_ratio", x.fwd_bytes / (1 + x.bwd_bytes)),
    ]:
        ok &= np.isclose(x[k], y, rtol=1e-6, atol=1e-9)
    return np.array(ok)


# The revised CSV stores the same eleven extra fields under these CIC names.
EXTRA = {CIC_COLUMN_MAP[k]: k for k in CORE_FEATURES if k not in FEATURES}


def normalize(t, day, counts, *, paired=False):
    counts["rows"] += len(t)
    a = t["Attempted Category"] != -1
    b = ~t.Protocol.isin([6, 17])
    counts["excluded_attempted"] += int(a.sum())
    counts["excluded_other_protocol"] += int((~a & b).sum())
    t = t.loc[~(a | b)].copy().rename(columns=MAP)
    y = t.Label.replace({"Botnet": "Bot", "Portscan": "PortScan"})
    if set(y) - set(LABELS):
        raise ValueError(str(set(y) - set(LABELS)))
    d = t[list(MAP.values())].astype("float64")
    for col in ("duration", "iat_max", "iat_min", "fwd_iat_mean", "bwd_iat_mean"):
        d[col] /= 1e6
    raw = (
        (d.duration >= 0)
        & (d.duration <= 120)
        & ((d.fwd_pkts + d.bwd_pkts > 1) | (d.duration == 0))
    )
    for side in ("fwd", "bwd"):
        d.loc[(t.Protocol == 17) | (d[side + "_pkts"] == 0), "init_win_" + side] = -1
    d = derived(d)
    ok = validate(d, t.Protocol) & raw
    counts["excluded_invalid"] += int((~ok).sum())
    d["label"] = pd.Categorical(y, categories=LABELS).codes
    d["day"] = np.int8(day)
    d["protocol"] = t.Protocol.astype("uint8")
    d["time"] = pd.to_datetime(t.Timestamp, format="ISO8601").astype("int64")
    if paired:
        # Align by the original pandas index before resetting it. Filtering can leave gaps.
        extra = t[list(EXTRA)].rename(columns=EXTRA).astype("float64")
        for key in extra:
            if key in CIC_TIME_COLS:
                extra[key] /= 1e6
        if (
            not np.isfinite(extra.loc[ok]).all().all()
            or (extra.loc[ok] < 0).any().any()
        ):
            raise ValueError("Invalid extra core measurements")
        d = pd.concat([d, extra], axis=1)
        d["source_row"] = t.index.to_numpy(dtype="int32")
    return d.loc[ok].reset_index(drop=True)


def build(path, out, *, paired=False):
    out.mkdir(exist_ok=True, parents=True)
    info = {"source": URL, "sha256": sha(path), "days": {}, "partition": {}}
    if (
        info["sha256"]
        != "97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883"
    ):
        raise ValueError("Unexpected input archive")
    frames = []
    with zipfile.ZipFile(path) as z:
        for day, name in enumerate(DAYS):
            c = Counter()
            raw = Counter()
            daily = []
            with z.open(name + ".csv") as f:
                for t in pd.read_csv(
                    f,
                    usecols=list(MAP)
                    + (list(EXTRA) if paired else [])
                    + ["Timestamp", "Protocol", "Label", "Attempted Category"],
                    chunksize=65000,
                ):
                    raw.update(t.Label.value_counts().to_dict())
                    daily.append(normalize(t, day, c, paired=paired))
            info["days"][name] = {"counts": dict(c), "labels": dict(raw)}
            x = pd.concat(daily, ignore_index=True)
            print(name, c, flush=True)
            x["group"] = hashes(x)
            x["part"] = np.int8(0)
            # First 60%, next 20%, last 20% of each day/family by start time.
            for label, ii in x.groupby("label").groups.items():
                if day == 0:
                    x.loc[ii, "part"] = 3
                elif label >= len(KNOWN):
                    x.loc[ii, "part"] = 4
                else:
                    u = x.loc[ii, "time"]
                    a, b = u.quantile([0.60, 0.80], interpolation="lower")
                    x.loc[ii, "part"] = (u > a).astype("int8") + (u > b).astype("int8")
            frames.append(x)
            del daily
    x = pd.concat(frames, ignore_index=True)
    del frames
    info["before_dedup"] = len(x)
    mixed = x.groupby("group")["label"].nunique()
    ambiguous = mixed.index[mixed > 1]
    ok = ~x.group.isin(ambiguous)
    info["conflicting_shared_inputs"] = len(ambiguous)
    info["conflicting_rows_removed"] = int((~ok).sum())
    # Keep a single observation per feature group. Prefer held-out records.
    x = (
        x.loc[ok]
        .sort_values(["part", "time"], ascending=[False, True], kind="stable")
        .drop_duplicates("group")
    )
    info["duplicates_removed"] = int(ok.sum() - len(x))
    print("Unique groups", len(x), flush=True)

    # Cap large day/label groups, keeping scarce families. Distribute remaining
    # slots deterministically across groups, without duplicating rows.
    keep = []
    rng = np.random.default_rng(701)
    for part, target in enumerate([600000, 135000, 135000, 100000, 30000]):
        groups = [g for _, g in x[x.part == part].groupby(["day", "label"], sort=True)]
        left = target
        if sum(map(len, groups)) < target:
            raise ValueError("Insufficient rows")
        for i, g in enumerate(sorted(groups, key=len)):
            size = min(len(g), left // (len(groups) - i))
            keep.append(g.iloc[rng.choice(len(g), size, replace=False)])
            left -= size
        assert left == 0
    a = pd.concat(keep, ignore_index=True)
    for i, name in enumerate(KEYS):
        b = a[a.part == i]
        info["partition"][name] = {
            LABELS[k]: int(v) for k, v in b.label.value_counts().items()
        }
        if i <= 2 and set(b.label) != set(range(len(KNOWN))):
            raise ValueError("Missing known class")
    print(info["partition"], flush=True)
    np.savez_compressed(
        out / "real.npz",
        X=a[FEATURES].to_numpy("float64"),
        y=a.label.to_numpy("int16"),
        protocol=a.protocol.to_numpy("uint8"),
        part=a.part.to_numpy("uint8"),
        day=a.day.to_numpy("uint8"),
        features=FEATURES,
        classes=LABELS,
        partitions=KEYS,
        days=DAYS,
    )
    if paired:
        # Rows have the same order as real.npz. Preserve the numeric provenance locally.
        np.savez_compressed(
            out / "columns34.npz",
            extra=a[list(EXTRA.values())].to_numpy("float64"),
            columns=list(EXTRA.values()),
            day=a.day.to_numpy("uint8"),
            row=a.source_row.to_numpy("int32"),
            time=a.time.to_numpy("int64"),
            group=a.group.to_numpy("uint64"),
        )
    info["retained"] = len(a)
    info["uncapped_unique"] = len(x)
    save(out / "improved_audit.json", info)


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("zip", type=Path)
    a.add_argument("output", type=Path)
    args = a.parse_args()
    build(args.zip, args.output)
