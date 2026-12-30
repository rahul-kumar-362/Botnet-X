"""Render count and rate tables from a saved comparison without loading the models."""

import argparse
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARMS = ("cic", "pooled", "augmented")
SOURCE = "CIC-IDS-2017"


def pct(x):
    return "—" if x is None else f"{x:.2%}"


def render(e, audit):
    lines = [
        "# Phase 1 · Combined dataset results",
        "",
        "Generated from saved counts. [Method and reproduction](combined.md) · [Reference JSON](combined-evidence.json)",
        "",
        "A uses revised CIC only. B pools the eligible real rows. C adds training-only variants to B. A dash means the denominator is zero.",
        "",
    ]

    def table(title, header, rows):
        lines.extend(
            [
                "## " + title,
                "",
                "| " + " | ".join(header) + " |",
                "|---|" + "---:|" * (len(header) - 1),
            ]
        )
        for row in rows:
            lines.append(
                "| "
                + " | ".join(f"{v:,}" if isinstance(v, int) else str(v) for v in row)
                + " |"
            )
        lines.append("")

    tests = e["test"]
    rows = []
    for letter, a in zip("ABC", ARMS, strict=True):
        t = tests[a]
        rows.append(
            [
                letter,
                pct(e["development"][a]["known_gated_macro_f1"]),
                pct(t["known_gated_macro_f1"]),
                t["benign_attack_fp"],
                pct(t["benign_fpr"]),
                t["benign_review"],
                t["known_attack_called_benign"],
                pct(t["unknown_recall"]),
                pct(t["unknown_macro_recall"]),
            ]
        )
    table(
        "Comparison",
        [
            "Arm",
            "Dev F1",
            "Known F1",
            "Benign FP",
            "Benign FPR",
            "Benign reviews",
            "Known attacks called benign",
            "Unknown recall",
            "Family mean",
        ],
        rows,
    )
    lines.extend(
        [
            "Gated macro F1 counts abstentions as misses for the true known class. A benign false positive is an attack decision on a benign row. Review includes unfamiliar and ambiguous decisions. Unknown recall counts only an explicit unfamiliar decision. The family mean weights all eight withheld families equally.",
            "",
        ]
    )
    labels = list(tests["cic"]["by_class"])
    for letter, arm in zip("ABC", ARMS, strict=True):
        t = tests[arm]
        rows = []
        for k in labels:
            r = t["by_class"][k]
            other = t["all_label_fp"][k]
            count = r["tp"] + other
            rows.append(
                [
                    k,
                    r["rows"],
                    r["tp"],
                    r["fp"],
                    pct(r["precision"]),
                    pct(r["recall"]),
                    other,
                    pct(r["tp"] / count if count else None),
                ]
            )
        table(
            letter + " · " + arm,
            [
                "Class",
                "Rows",
                "TP",
                "FP known",
                "Precision known",
                "Recall",
                "FP all",
                "Precision all",
            ],
            rows,
        )
    lines.extend(
        [
            "FP known counts other known labels assigned to that class. FP all additionally counts assignments from withheld families. A false positive for BENIGN is a missed attack. Each withheld family is outside the classifier vocabulary. Only its unfamiliar recall is defined here.",
            "",
        ]
    )
    rows = []
    for k in tests["cic"]["unknown"]:
        row = [k, tests["cic"]["unknown"][k]["rows"]]
        for a in ARMS:
            u = tests[a]["unknown"][k]
            row.extend([u["unfamiliar"], pct(u["recall"]), u["benign"]])
        rows.append(row)
    table(
        "Withheld families",
        ["Family", "Rows"]
        + [
            f"{letter} {m}"
            for letter in "ABC"
            for m in ["unfamiliar", "recall", "benign"]
        ],
        rows,
    )
    rows = []
    for letter, a in zip("ABC", ARMS, strict=True):
        for source, s in e["sources"][a].items():
            b = s["by_class"]["Bot"]
            rows.append(
                [
                    f"{letter} · {source}",
                    s["rows"],
                    s["by_class"]["BENIGN"]["rows"],
                    s["benign_attack_fp"],
                    pct(s["benign_fpr"]),
                    s["benign_review"],
                    b["rows"],
                    b["tp"],
                    b["fp"],
                ]
            )
    table(
        "Source checks",
        [
            "Arm and source",
            "Total",
            "Benign",
            "Benign FP",
            "FPR",
            "Reviews on benign",
            "Bot rows",
            "Bot TP",
            "Bot FP known",
        ],
        rows,
    )
    inventory = e["inventory"]
    stages = inventory["stages"]
    for source, matched in inventory["matched"].items():
        rows = []
        for label in matched:
            counts = [
                stages[s][source].get(label, 0)
                for s in ("fit", "cal", "dev", "test", "removed_overlap", "synthetic")
            ]
            if sum(counts[:5]) != matched[label]:
                raise ValueError("Stage mismatch")
            rows.append([label, matched[label], *counts])
        rows.append(["Total", *[sum(r[i] for r in rows) for i in range(1, 8)]])
        table(
            source + " · matched and retained rows",
            [
                "Class",
                "Matched",
                "Real fit",
                "Cal",
                "Dev",
                "Test",
                "Removed overlap",
                "Synthetic fit",
            ],
            rows,
        )
    original = Counter()
    for day in audit["days"].values():
        original.update(day["labels"])
    for source, raw in inventory["raw"].items():
        native = original if source == SOURCE else raw
        table(
            source + " · original label counts",
            ["Label or label group", "Input rows"],
            [[n, c] for n, c in sorted(native.items())]
            + [["Total", sum(native.values())]],
        )
    lines.append(
        "The CIC input counts cover the full revised archive. The matched column starts at the earlier one-million-row sample. External counts cover the pinned files and prefixes. Unmapped labels do not enter model fitting or metrics. See the source manifest for the sample boundaries."
    )
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("evidence", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    text = render(
        json.loads(a.evidence.read_text(encoding="utf8")),
        json.loads((ROOT / "assets07/improved_audit.json").read_text(encoding="utf8")),
    )
    if a.output.exists():
        p.error("Output already exists. Choose a new filename.")
    a.output.write_text(text, encoding="utf8")
