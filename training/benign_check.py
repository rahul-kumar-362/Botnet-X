"""Additional benign-only stress check on unused feature groups from two source files."""

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from core.loader import _transform_raw_df
from core.schema import CIC_COLUMN_MAP
from training import dataset, portable
from training.run import counts, score


def groups(frame):
    return pd.util.hash_pandas_object(
        dataset.project(frame, "shared21") + 0.0, index=False
    ).to_numpy()


def extra(folder, models, prepared):
    raw, _, _, meta = dataset.load(prepared)
    report = json.loads((models / "report.json").read_text())
    if report["dataset_sha256"] != dataset.digest(prepared):
        raise ValueError("Select the exact training data for these models.")
    blocked = groups(raw)
    result = {
        "scope": "Additional, previously unused benign vectors from the same corpus. Same captures, no independent network or live accuracy claim.",
        "files": {},
    }
    columns = set(CIC_COLUMN_MAP.values()) | {"Label"}
    paths = {p.name.lower(): p for p in folder.glob("*.csv")}
    for i in (0, 5):
        file = meta["files"][i]
        path = paths[file["name"].lower()]
        if dataset.digest(path) != file["sha256"]:
            raise ValueError("CSV does not match original file")
        pieces = []
        rng = np.random.default_rng(516 + i)
        with pd.read_csv(
            path,
            usecols=lambda c: c.strip() in columns,
            encoding_errors="replace",
            chunksize=25000,
        ) as reader:
            for batch in reader:
                x, labels = _transform_raw_df(batch)
                x = x[labels == "BENIGN"].copy()
                h = groups(x)
                x["group"] = h
                x = x[~np.isin(h, blocked)].drop_duplicates("group")
                x["draw"] = rng.random(len(x))
                pieces.append(x)
        pool = pd.concat(pieces, ignore_index=True).drop_duplicates("group")
        frame = pool.nsmallest(20000, "draw")
        if len(frame) != 20000:
            raise ValueError("Too few unique benign rows")
        blocked = np.concatenate([blocked, frame.group.values])
        results = {}
        for profile in dataset.PROFILES:
            b = portable.load(models / profile, profile)
            cats, cls, _ = score(b, dataset.project(frame, profile))
            results[profile] = {
                **counts(cats),
                "bot": int(((cats == "class") & (cls == 1)).sum()),
            }
        print(path.name, results, flush=True)
        result["files"][file["name"]] = results
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--folder", type=Path, default=Path("CIC-IDS-2017"))
    p.add_argument("--models", type=Path, required=True)
    p.add_argument(
        "--dataset", type=Path, default=Path("research-runs/CIC2017-v06.npz")
    )
    args = p.parse_args()
    with threadpool_limits(limits=2):
        report = extra(args.folder, args.models, args.dataset)
    with (args.models / "benign-check.json").open("x") as f:
        json.dump(report, f, indent=2, allow_nan=False)
