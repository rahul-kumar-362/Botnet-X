"""
Real CIC-IDS-2017 dataset loader, normalizer, stratified cache builder, and live replay bank.
Handles all 8 ISCX CSV files in CIC-IDS-2017/, cleans NaN/Inf and label encoding quirks,
converts microsecond timing columns to seconds to match live Scapy capture, and caches a
fast stratified working dataset + real replay bank.
"""

import glob
import os
import joblib
import numpy as np
import pandas as pd

from core.schema import (
    CIC_COLUMN_MAP,
    CIC_TIME_COLS,
    FEATURES,
    UNSEEN_FAMILIES,
)

CIC_DIR = "CIC-IDS-2017"
CACHE_PATH = "data/cic_dataset.pkl"
REPLAY_BANK_PATH = "data/replay_bank.pkl"

# Per-file caps when assembling the stratified working cache so rare families
# (Bot=1966, Web Attack=2180, Infiltration=36, Heartbleed=11) are kept 100% intact.
DEFAULT_CAPS = {
    "BENIGN": 4500,  # across 8 files -> ~36,000 real benign flows
    "DDoS": 9000,
    "PortScan": 9000,
    "DoS Hulk": 9000,
    "DoS GoldenEye": 9000,
    "FTP-Patator": 7938,
    "SSH-Patator": 5897,
    "DoS slowloris": 5796,
    "DoS Slowhttptest": 5499,
    "Bot": 1966,
    "Web Attack - Brute Force": 1507,
    "Web Attack - XSS": 652,
    "Infiltration": 36,
    "Web Attack - Sql Injection": 21,
    "Heartbleed": 11,
}


def _clean_label(series: pd.Series) -> pd.Series:
    return (
        series.astype(str)
        .str.replace("\ufffd", "-", regex=False)
        .str.replace("  ", " ", regex=False)
        .str.replace(" - - ", " - ", regex=False)
        .str.strip()
    )


def _transform_raw_df(
    df: pd.DataFrame, label_col: str = "Label"
) -> tuple[pd.DataFrame, np.ndarray]:
    df = df.copy()
    df.columns = [c.strip() for c in df.columns]
    out = pd.DataFrame(index=df.index)
    for feat, col in CIC_COLUMN_MAP.items():
        out[feat] = pd.to_numeric(df[col], errors="coerce")

    for col in CIC_TIME_COLS:
        out[col] = np.clip(out[col].values, 0.0, None) / 1e6

    # Ensure strictly non-negative counts/rates while allowing -1 for init_win_* (UDP flows)
    for col in FEATURES:
        if col in ("init_win_fwd", "init_win_bwd", "bytes_ratio"):
            continue
        if col in out.columns:
            out[col] = np.clip(out[col].values, 0.0, None)

    out["duration"] = np.clip(out["duration"].values, 1e-6, None)
    out["fwd_bytes"] = np.clip(out["fwd_bytes"].values, 0.0, None)
    out["bwd_bytes"] = np.clip(out["bwd_bytes"].values, 0.0, None)
    out["bytes_ratio"] = out["fwd_bytes"] / (out["bwd_bytes"] + 1.0)
    out = out[FEATURES].replace([np.inf, -np.inf], 0.0).fillna(0.0)
    labels = _clean_label(df[label_col.strip()]).values
    return out, labels


def load_csv(path: str, label_col: str = "Label", benign_name: str = "BENIGN"):
    """Load a single CIC-IDS-2017 style CSV and return (X, y, class_names)."""
    raw = pd.read_csv(path, low_memory=False)
    out, labels = _transform_raw_df(raw, label_col=label_col)
    names = [benign_name] + sorted(set(labels) - {benign_name})
    mapping = {n: i for i, n in enumerate(names)}
    y = pd.Series(labels).map(mapping).values
    return out, y, names


def _sample_file(path, seed, chunk_size=25000):
    """Sample label indices first, then read only needed columns in bounded batches.

    Preserve both the seeded per-family sample and its order, so downstream
    stratified splits reproduce the original full-frame loader.
    """
    labels = pd.read_csv(
        path, usecols=lambda c: c.strip() == "Label", encoding_errors="replace"
    ).iloc[:, 0]
    labels = _clean_label(labels)
    selected = []
    for name, group in labels.groupby(labels):
        cap = DEFAULT_CAPS.get(name, 5000)
        pick = group.sample(cap, random_state=seed) if len(group) > cap else group
        selected.extend(pick.index)
    if not selected:
        raise ValueError(f"No labelled rows in {path}")
    keep = np.zeros(len(labels), dtype=bool)
    keep[selected] = True
    needed = set(CIC_COLUMN_MAP.values()) | {"Label"}
    batches = []
    with pd.read_csv(
        path,
        usecols=lambda c: c.strip() in needed,
        chunksize=chunk_size,
        encoding_errors="replace",
    ) as reader:
        for batch in reader:
            mask = keep[batch.index]
            if mask.any():
                batches.append(batch.loc[mask].copy())
    sample = pd.concat(batches).loc[selected].reset_index(drop=True)
    return _transform_raw_df(sample)


def build_cic_cache(
    cic_dir: str = CIC_DIR,
    cache_path: str = CACHE_PATH,
    replay_path: str = REPLAY_BANK_PATH,
    seed: int = 42,
) -> pd.DataFrame:
    """Ingest all CSVs in CIC-IDS-2017/, build clean stratified dataset & replay bank."""
    files = sorted(glob.glob(os.path.join(cic_dir, "*.csv")))
    if not files:
        raise FileNotFoundError(f"No CSV files found in {cic_dir}/")

    os.makedirs(os.path.dirname(cache_path) or "data", exist_ok=True)
    frames = []
    for f in files:
        X_sub, y_sub = _sample_file(f, seed)
        X_sub["Label"] = y_sub
        X_sub["SourceFile"] = os.path.basename(f)
        frames.append(X_sub)

    full = pd.concat(frames, ignore_index=True)
    full.to_pickle(cache_path)

    # Build lightweight replay bank (up to 1,200 real flows per class for live streaming)
    bank = {}
    for lbl, grp in full.groupby("Label"):
        n_keep = min(len(grp), 1500 if lbl == "BENIGN" else 1000)
        sample = grp.sample(n_keep, random_state=seed)[FEATURES]
        bank[lbl] = sample.to_dict("records")
    joblib.dump(bank, replay_path, compress=3)
    return full


def load_cic_dataset(rebuild: bool = False) -> pd.DataFrame:
    """Load the clean stratified CIC-IDS-2017 cache (building it on first run)."""
    if rebuild or not os.path.exists(CACHE_PATH):
        return build_cic_cache()
    return pd.read_pickle(CACHE_PATH)


def load_replay_bank() -> dict[str, list[dict]]:
    """Load real CIC-IDS-2017 flow records grouped by attack family for live replay."""
    if not os.path.exists(REPLAY_BANK_PATH):
        build_cic_cache()
    return joblib.load(REPLAY_BANK_PATH)


def load_cic_split(
    unseen_families: list[str] | None = None,
    rebuild: bool = False,
):
    """
    Split CIC-IDS-2017 into:
      - Known training/eval dataframe: (X_known, y_known, known_names)
      - Held-out zero-day dataframe: (X_unseen, unseen_labels_str)
    """
    unseen_set = set(UNSEEN_FAMILIES if unseen_families is None else unseen_families)
    df = load_cic_dataset(rebuild=rebuild)

    known_df = df[~df["Label"].isin(unseen_set)].copy()
    unseen_df = df[df["Label"].isin(unseen_set)].copy()

    # Keep BENIGN as class 0, rest alphabetically
    avail = sorted(set(known_df["Label"]) - {"BENIGN"})
    known_names = ["BENIGN"] + avail
    mapping = {n: i for i, n in enumerate(known_names)}

    X_known = known_df[FEATURES].reset_index(drop=True)
    y_known = known_df["Label"].map(mapping).values

    X_unseen = unseen_df[FEATURES].reset_index(drop=True)
    y_unseen_str = unseen_df["Label"].values
    return X_known, y_known, known_names, X_unseen, y_unseen_str
