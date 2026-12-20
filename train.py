"""Offline candidate training and explicit local promotion. Never load untrusted pickle files."""

import argparse
import json
import os
from pathlib import Path
from datetime import datetime, timezone
import numpy as np
from sklearn.metrics import f1_score
from sklearn.neural_network import MLPRegressor
from core import model as M
from core.audit import test_overlap, family_results
from core.loader import load_cic_split
from core.synth import make_dataset, gen
from core.schema import KNOWN_CLASSES, UNSEEN_FAMILIES

ROOT = Path("models")


def fit(synthetic=False, autoencoder=False):
    if synthetic:
        X, y, names = make_dataset(320)
        unseen = gen("botnet_p2p", 180, np.random.default_rng(42))
    else:
        if len(list(Path("CIC-IDS-2017").glob("*.csv"))) != 8:
            raise SystemExit(
                "Expected the 8 CIC-IDS-2017 CSVs. For a smoke test only, use --synthetic."
            )
        X, y, names, unseen, families = load_cic_split(rebuild=True)
        if set(names) != set(KNOWN_CLASSES) or set(families) != set(UNSEEN_FAMILIES):
            raise SystemExit(
                "Unexpected dataset labels. Inspect the CSVs before training."
            )
    bundle, (test, truth) = M.train(X, y, names)
    preds = bundle["clf"].predict(test)

    def unknown(rows):
        return np.asarray(
            [g["status"].startswith("unknown") for g in M.gate(bundle, rows)]
        )

    test_unknown = unknown(test)
    unseen_unknown = unknown(unseen)
    stats = dict(
        overlap=test_overlap(X, test, truth, preds),
        families=[] if synthetic else family_results(families, unseen_unknown),
        source="Synthetic" if synthetic else "CIC-IDS-2017",
        created=datetime.now(timezone.utc).isoformat(),
        accuracy=float(np.mean(preds == truth)),
        macro_f1=float(f1_score(truth, preds, average="macro")),
        false_unknown=float(test_unknown.mean()),
        unknown_recall=float(unseen_unknown.mean()),
        test_rows=len(test),
        unseen_rows=len(unseen),
        classes=names,
    )
    if autoencoder:
        # Independent shadow experiment. No effect on live scoring or gate selection.
        from sklearn.model_selection import train_test_split

        Xfit, Xtmp, yfit, ytmp = train_test_split(
            X, y, test_size=0.4, stratify=y, random_state=42
        )
        cal, _, yc, _ = train_test_split(
            Xtmp, ytmp, test_size=0.5, stratify=ytmp, random_state=42
        )
        z = lambda x: bundle["scaler"].transform(M._log_xform(x))
        samples = z(Xfit[yfit == 0])[:8000]
        ae = MLPRegressor(
            hidden_layer_sizes=(24, 8, 24),
            early_stopping=True,
            random_state=42,
            max_iter=120,
        ).fit(samples, samples)

        def error(rows):
            a = z(rows)
            return np.mean((ae.predict(a) - a) ** 2, axis=1)

        threshold = float(np.quantile(error(cal[yc == 0]), 0.99))
        stats["autoencoder"] = {
            "threshold": threshold,
            "unseen_flag_rate": float(np.mean(error(unseen) > threshold)),
            "benign_flag_rate": float(np.mean(error(test[truth == 0]) > threshold)),
        }
        bundle["ae"] = ae
    bundle["report"] = stats
    return bundle


def activate(name):
    report = json.loads((ROOT / name / "report.json").read_text())
    if report["source"] == "Synthetic":
        raise SystemExit("Synthetic candidates cannot monitor live traffic.")
    if not (ROOT / name / "bundle.pkl").is_file():
        raise SystemExit("Missing bundle")
    (ROOT / "active.tmp").write_text(name)
    os.replace(ROOT / "active.tmp", ROOT / "active")
    print("Selected", name, "Restart the service to load this version.")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--synthetic", action="store_true")
    p.add_argument("--autoencoder", action="store_true")
    p.add_argument("--activate", type=str)
    args = p.parse_args()
    if args.activate:
        if not args.activate.isalnum():
            p.error("Invalid candidate ID")
        activate(args.activate)
    else:
        b = fit(args.synthetic, args.autoencoder)
        ident = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
        dest = ROOT / ident
        dest.mkdir(parents=True)
        b["report"]["id"] = ident
        M.save(b, dest / "bundle.pkl")
        out = json.dumps(b["report"], indent=2)
        (dest / "report.json").write_text(out)
        print(out)
