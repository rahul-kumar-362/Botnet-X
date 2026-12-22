"""Offline evaluation. Does not contact the service, activate models, or write captures."""

import argparse
import json
from collections import Counter
from pathlib import Path

import pandas as pd

from core import model
from core.compat import FLAGS, category, cause, first_packet_features, sample_spreads
from core.detector import Flow, active_bundle
from core.schema import FEATURES, KNOWN_CLASSES
from eval.compatibility import distance_report, transitions


def read_sample(path):
    """Validate private feature summaries. Never fabricate missing flags or truth."""
    rows = []
    with path.open("rb") as file:
        while line := file.readline(16385):
            if len(rows) == 2000 or len(line) > 16384:
                raise ValueError("Sample exceeds 2,000 rows or 16 KiB per row")
            try:
                record = json.loads(line)
                if not isinstance(record, dict) or set(record) - {
                    "features",
                    "proto",
                    "capture_state",
                    "first_flags",
                }:
                    raise ValueError
                if not record.get("capture_state"):
                    raise ValueError
                # Addresses exist only for schema validation, never for behaviour inference.
                flow = Flow(
                    src="192.0.2.1",
                    dst="192.0.2.2",
                    uid="offline-check",
                    collector="scapy",
                    **record,
                )
                rows.append(flow)
            except (TypeError, ValueError):
                raise ValueError(
                    f"Invalid feature record at line {len(rows) + 1}"
                ) from None
    if not rows:
        raise ValueError("Empty diagnostic sample")
    return rows


def tally(results):
    counts = Counter(category(g) for g in results)
    reasons = Counter(cause(g) for g in results)
    return dict(
        reasons={k: reasons[k] for k in ("outside", "empty", "both", "unspecified")},
        rows=len(results),
        suggested=len(results) - counts["benign"],
        **{k: counts[k] for k in ("benign", "unfamiliar", "ambiguous", "class")},
    )


def diagnostics(bundle, rows):
    raw = pd.DataFrame([r.features for r in rows])[FEATURES]
    results = model.gate(bundle, raw)
    by_state = {
        state: tally([g for g, r in zip(results, rows) if r.capture_state == state])
        for state in sorted({r.capture_state for r in rows})
    }
    paired = [i for i, r in enumerate(rows) if r.first_flags is not None]
    comparison = None
    states = [r.capture_state for r in rows]
    distance = dict(
        interpretation="Offline sensitivity only. Replace one group at a time with its nearest reference values. Counts overlap. A threshold crossing is neither a correction nor a safety verdict.",
        full_counts=distance_report(bundle, raw, results, states),
    )
    if paired:
        original = [results[i] for i in paired]
        adjusted = pd.DataFrame(
            [
                first_packet_features(rows[i].features, rows[i].first_flags)
                for i in paired
            ]
        )[FEATURES]
        candidate = model.gate(bundle, adjusted)
        spread = pd.DataFrame([sample_spreads(f) for f in adjusted.to_dict("records")])[
            FEATURES
        ]
        experiment = (
            candidate if spread.equals(adjusted) else model.gate(bundle, spread)
        )
        paired_states = [states[i] for i in paired]
        distance["first_packet"] = distance_report(
            bundle, adjusted, candidate, paired_states
        )
        groups = {}
        for state in sorted(set(paired_states)):
            positions = [j for j, name in enumerate(paired_states) if state == name]
            full, first, sd = (
                [seq[j] for j in positions] for seq in (original, candidate, experiment)
            )
            groups[state] = dict(
                full_counts=tally(full),
                first_packet=tally(first),
                first_plus_sample_sd=tally(sd),
                flag_effect=transitions(full, first),
                spread_effect=transitions(first, sd),
                above_binary_range=int(
                    (raw.iloc[[paired[j] for j in positions]][list(FLAGS)] > 1)
                    .any(axis=1)
                    .sum()
                ),
            )
        comparison = dict(
            by_state=groups,
            unpaired_tcp=sum(r.proto == "TCP" for r in rows) - len(paired),
            first_plus_sample_sd=tally(experiment),
            sd_changed_categories=sum(
                category(a) != category(b) for a, b in zip(candidate, experiment)
            ),
            full_counts=tally(original),
            first_packet=tally(candidate),
            changed_categories=sum(
                category(a) != category(b) for a, b in zip(original, candidate)
            ),
        )
    return dict(
        format_version=2,
        sensitivity=distance,
        model=bundle["report"]["id"],
        raw=tally(results),
        by_state=by_state,
        above_binary_range=int((raw[list(FLAGS)] > 1).any(axis=1).sum()),
        paired_tcp=comparison,
        scope="Unlabelled sample. No accuracy or attack rate can be inferred.",
    )


def holdout_frames(cache):
    """Exclude the entire Friday from fitting and calibration, including all Bot rows."""
    days = cache.SourceFile.str.split("-").str[0]
    if set(days) != {"Monday", "Tuesday", "Wednesday", "Thursday", "Friday"}:
        raise ValueError("Expected all five CIC-IDS-2017 weekdays")
    pool = cache.loc[(days != "Friday") & cache.Label.isin(KNOWN_CLASSES)].copy()
    target = cache.loc[
        cache.SourceFile.str.startswith("Friday-WorkingHours-Morning.")
        & cache.Label.isin(["BENIGN", "Bot"])
    ].copy()
    if (
        "Bot" in set(pool.Label)
        or set(target.Label) != {"BENIGN", "Bot"}
        or "BENIGN" not in set(pool.Label)
    ):
        raise ValueError("Unexpected CIC labels for Friday holdout")
    # Never consult the test labels in constructing a match. Drop exact
    # matches with the entire pre-Friday pool (including its internal test split).
    seen = pd.MultiIndex.from_frame(target[FEATURES]).isin(
        pd.MultiIndex.from_frame(pool[FEATURES])
    )
    return pool, target.loc[~seen], int(seen.sum())


def friday(cache):
    pool, test, removed = holdout_frames(cache)
    names = ["BENIGN", *sorted(set(pool.Label) - {"BENIGN"})]
    y = pool.Label.map({n: i for i, n in enumerate(names)}).to_numpy()
    candidate, _ = model.train(pool[FEATURES], y, names)

    def assess(frame):
        if set(frame.Label) != {"Bot", "BENIGN"}:
            raise ValueError("Both test labels required")
        return {
            name: tally(model.gate(candidate, group[FEATURES]))
            for name, group in frame.groupby("Label")
        }

    return dict(
        scope="CIC-IDS-2017 capped sample. Separate in-memory model. Friday excluded. No Bot class in training. Suggestions include abstentions.",
        reference_pool=len(pool),
        classes=names,
        overlap_removed=removed,
        friday_morning=assess(test),
        unique_per_label=assess(test.drop_duplicates(FEATURES + ["Label"])),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--sample", type=Path)
    mode.add_argument(
        "--friday", action="store_true", help="Use existing trusted project CIC cache"
    )
    args = parser.parse_args()
    if args.friday:
        path = Path("data/cic_dataset.pkl")
        if not path.exists():
            parser.error("Requires the locally built CIC dataset cache")
        result = friday(pd.read_pickle(path))
    else:
        bundle = active_bundle()
        if bundle is None:
            parser.error("Requires an active CIC model")
        try:
            result = diagnostics(bundle, read_sample(args.sample))
        except (ValueError, OSError) as error:
            parser.error(str(error))
    print(json.dumps(result, indent=2))
