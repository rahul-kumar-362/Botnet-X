"""Compare frozen research models on exactly the same local diagnostic windows."""

import argparse
import json
import sys
import os
import subprocess
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
from threadpoolctl import threadpool_limits

from training import dataset, portable
from training.run import counts, score


def compare(frame, states, folder):
    states = np.asarray(states)
    if (
        not len(frame)
        or len(frame) != len(states)
        or not set(states)
        <= {"responded", "refused", "partial", "unanswered", "datagram"}
    ):
        raise ValueError("Invalid or empty sample")
    profiles = {}
    predictions = {}
    with threadpool_limits(limits=2):
        for name in dataset.PROFILES:
            b = portable.load(folder / name, name)
            cats, cls, _ = score(b, dataset.project(frame, name))
            predictions[name] = cats
            profiles[name] = dict(
                total=counts(cats),
                by_state={
                    str(state): counts(cats[states == state])
                    for state in np.unique(states)
                },
                attack_predictions={
                    label: int(((cats == "class") & (cls == i)).sum())
                    for i, label in enumerate(dataset.KNOWN_CLASSES)
                    if i
                },
                classifier_sha256=dataset.digest(folder / name / "classifier.ubj"),
            )
    pairs = {}
    for name in dataset.PROFILES:
        if name == "reference34":
            continue
        pairs[name] = {}
        for state in np.unique(states):
            mask = states == state
            a = predictions["reference34"][mask] == "unfamiliar"
            b = predictions[name][mask] == "unfamiliar"
            pairs[name][str(state)] = dict(
                left=int((a & ~b).sum()),
                entered=int((~a & b).sum()),
                still=int((a & b).sum()),
            )
    return dict(
        format="bx06-comparison",
        created=datetime.now().astimezone().isoformat(),
        scope="Unlabelled observations. No accuracy or threat verdict. No activation.",
        profiles=profiles,
        transitions=pairs,
    )


def local(path, folder):
    from eval.reliability import read_sample

    rows = read_sample(path)
    result = compare(
        pd.DataFrame([r.features for r in rows]),
        [r.capture_state for r in rows],
        folder,
    )
    result["sample"] = path.stem
    result["input"] = "local diagnostic"
    return result


def main():
    from scripts.diagnostics import candidates

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--models", type=Path)
    parser.add_argument("--sample", type=Path)
    parser.add_argument("--data", type=Path, default=Path("data"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.models is None:
        base = Path(__file__).resolve().parents[1]
        print("Compare on this computer. Leave your monitoring windows open.")
        print(
            "Press Enter for the included CPU models, or paste the folder containing your own extracted Colab report.json."
        )
        value = input("Candidate folder: ").strip().strip('"')
        args.models = Path(value) if value else base / "shadow-v06"
    if not args.sample:
        paths = candidates(args.data)
        if not paths:
            raise ValueError(
                "No saved timestamped diagnostic samples in the selected data directory."
            )
        for i, path in enumerate(paths, 1):
            print(f"{i:2}. {path.name}  {path.stat().st_size:,} bytes")
        choice = input(
            "Enter the number matching your saved baseline (blank cancels): "
        ).strip()
        if not choice:
            return
        if choice not in {str(i + 1) for i in range(len(paths))}:
            raise ValueError("Unknown file number")
        args.sample = paths[int(choice) - 1]
    result = local(args.sample, args.models)
    out = args.output or args.sample.parent / (
        "shadow-comparison-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f") + ".json"
    )
    with out.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2, allow_nan=False)
    for k, v in result["profiles"].items():
        print(k, v["total"])
    print("Saved aggregate results:", out.resolve())
    if sys.platform == "win32":
        explorer = Path(os.environ.get("SystemRoot", "")) / "explorer.exe"
        if explorer.is_absolute() and explorer.is_file():
            try:
                subprocess.Popen([str(explorer), "/select,", str(out.resolve())])
            except OSError:
                pass


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        raise SystemExit(f"Could not compare: {exc}") from None
    except (KeyboardInterrupt, EOFError):
        print("Cancelled.")
