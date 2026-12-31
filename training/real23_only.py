"""Rebuild only real23 on the paired revised CIC rows. No synthetic data."""

import argparse
import json
from pathlib import Path

import numpy as np
from threadpoolctl import threadpool_limits

from core import model
from lab07 import prepare
from lab07.audit import save, sha
from lab07.generate import load_real
from training import baseline, dataset, paired, portable
from training.run import check_roundtrip, score

ROOT = Path(__file__).resolve().parents[1]
# The same model file hashes that training/focus.py accepts.
PINNED = {
    "classifier.ubj": "40bfae5916420e77030ab4758a52cdf07edfe43880c11e8d7248df7d993e0950",
    "gate.npz": "30ff755032b7095ed026778948368a519e4b5014fb5d65515f36abe966071606",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--out", type=Path, default=Path("research-runs/real23-only"))
    args = parser.parse_args()
    spec = json.loads((ROOT / "lab07/archive.json").read_text(encoding="utf-8"))
    if sha(args.archive) != spec["sha256"]:
        parser.error("Source archive checksum mismatch")
    out = args.out
    # Reuse prepared data from an earlier run.
    # An existing model is only re-checked, never retrained or overwritten.
    trained = (out / "real23").exists()
    if not (out / "data" / "improved_audit.json").is_file():
        out.mkdir(parents=True, exist_ok=False)
        prepare.build(args.archive, out / "data", paired=True)
    x, y, _, t = load_real(out / "data")
    # Same partition names and order as lab07.fit.inputs, which paired.train uses.
    ids = {k: np.flatnonzero(t == i) for i, k in enumerate(prepare.KEYS)}
    ids["fit"] = ids.pop("train")
    ids["cal"] = ids.pop("calibration")
    x = dataset.project(x, "windows23")
    with np.load(out / "data" / "columns34.npz", allow_pickle=False) as a:
        day, row, times, h = (a[k] for k in ("day", "row", "time", "group"))
    if not np.array_equal(prepare.hashes(x), h):
        raise ValueError("Rows are misaligned")
    ids = paired.split_known(y, day, times, ids)
    part = np.empty(len(y), dtype="uint8")
    for i, k in enumerate(ids):
        part[ids[k]] = i
    np.savez_compressed(
        out / "split.npz",
        day=day, row=row, group=h, labels=y, part=part, names=list(ids),
    )
    z = x[dataset.PROFILES["windows23"]]
    with threadpool_limits(limits=2):
        if not trained:
            b = model.fit_partition(
                z.iloc[ids["fit"]], y[ids["fit"]], z.iloc[ids["cal"]], y[ids["cal"]],
                prepare.KNOWN, **paired.PARAMS,
            )
            portable.save(b, out / "real23", "windows23")
        saved = portable.load(out / "real23", "windows23")
        if not trained:
            check_roundtrip(b, saved, z.iloc[ids["dev"][:256]])
        dev = baseline.measure(
            y[ids["dev"]], *score(saved, z.iloc[ids["dev"]]), "dev"
        )
    reference = json.loads(
        (ROOT / "docs/phase-1-evidence.json").read_text(encoding="utf-8")
    )
    result = {
        "split_match": baseline.evidence(out, {})["split_sha256"]
        == reference["split_sha256"],
        "development_match": dev == reference["metrics"]["dev"]["real23"],
        "pinned_model_match": all(
            sha(out / "real23" / k) == v for k, v in PINNED.items()
        ),
    }
    files = ("classifier.ubj", "gate.npz", "manifest.json")
    hashed = {k: sha(out / "real23" / k) for k in files}
    save(out / "check.json", {**result, "model_sha256": hashed, "development": dev})
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
