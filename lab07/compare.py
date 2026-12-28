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

from training.dataset import project
from training.run import counts
from .audit import sha
from .benchmark import predict


def compare(frame, proto, states, folder):
    states = np.asarray(states)
    if (
        not len(frame)
        or len(frame) != len(proto)
        or len(frame) != len(states)
        or not set(states)
        <= {"responded", "refused", "unanswered", "partial", "datagram"}
        or not np.array_equal(np.asarray(proto) == 17, states == "datagram")
    ):
        raise ValueError("Invalid diagnostic state")
    meta = json.loads((folder / "report.json").read_text())
    if meta.get("format") != "bx07-training" or sha(folder / "support.npz") != meta.get(
        "support_sha256"
    ):
        raise ValueError("Incompatible model")
    with threadpool_limits(limits=2):
        outputs = predict(folder, project(frame, "windows23"), proto, states)
    profiles = {
        k: dict(
            total=counts(v),
            by_state={str(s): counts(v[states == s]) for s in np.unique(states)},
        )
        for k, v in outputs.items()
    }
    return dict(
        format="bx07-sample",
        profiles=profiles,
        guarded=int(np.sum(outputs["real_only"] != outputs["guard"])),
        model_id=sha(folder / "report.json")[:16],
    )


def local(path, folder):
    from eval.reliability import read_sample

    rows = read_sample(path)
    return compare(
        pd.DataFrame([r.features for r in rows]),
        np.array([6 if r.proto == "TCP" else 17 for r in rows]),
        [r.capture_state for r in rows],
        folder,
    )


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
        args.models = Path(value) if value else base / "shadow-v07"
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
        "v07-comparison-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f") + ".json"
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
