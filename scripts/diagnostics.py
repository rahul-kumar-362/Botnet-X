"""Inspect local monitor samples and save aggregate counts without stopping capture."""

import json
import re
from datetime import datetime
from pathlib import Path

from core.detector import active_bundle
from core.pipeline import SAMPLE_NAME
from eval.reliability import diagnostics, read_sample


def candidates(folder):
    return sorted(
        (
            p
            for p in folder.glob("live-baseline-*.jsonl")
            if re.fullmatch(SAMPLE_NAME, p.name) and not p.is_symlink() and p.is_file()
        ),
        reverse=True,
    )


def summarize(path, bundle):
    if path.is_symlink() or not re.fullmatch(SAMPLE_NAME, path.name):
        raise ValueError("Choose an original monitor sample.")
    if not path.stat().st_size:
        raise ValueError("Empty file. Wait for a flow to close and try again.")
    rows = read_sample(path)
    if not any(row.first_flags is not None for row in rows):
        print("No first TCP flags recorded. The paired test is unavailable.")
    result = diagnostics(bundle, rows)
    result["generated_at"] = datetime.now().astimezone().isoformat()
    result["sample_started_local"] = path.stem.removeprefix("live-baseline-")
    out = path.parent / (
        "comparison-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f") + ".json"
    )
    body = json.dumps(result, indent=2, allow_nan=False)
    with out.open("x", encoding="utf-8") as file:
        file.write(body + "\n")
    print(
        f"{len(rows)} rows read. {result['raw']['unfamiliar']} unfamiliar. No accuracy estimate."
    )
    print(f"Aggregate report saved to {out.resolve()}")
    print("Keep raw samples, access.json and database files private.")
    return out


def main(folder=Path("data")):
    paths = candidates(folder)[:10]
    if not paths:
        raise ValueError(
            "No timestamped monitor samples in data. Select Y for diagnostics next time you start monitor.cmd. Leave any current capture running."
        )
    print(
        "Newest ten timestamped monitor samples. Check the name under Overview > Collector health."
    )
    for n, p in enumerate(paths, 1):
        info = p.stat()
        print(
            f"{n:2}. {p.name}   {info.st_size:,} bytes   saved {datetime.fromtimestamp(info.st_mtime):%Y-%m-%d %H:%M:%S}"
        )
    answer = input("File number for an aggregate report (Enter to cancel): ").strip()
    if not answer:
        return
    if answer not in {str(i + 1) for i in range(len(paths))}:
        raise ValueError("Unknown file number.")
    bundle = active_bundle()
    if bundle is None:
        raise ValueError("An active trusted CIC model is required for comparison.")
    summarize(paths[int(answer) - 1], bundle)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        raise SystemExit(str(error)) from None
    except (KeyboardInterrupt, EOFError):
        print("Cancelled.")
