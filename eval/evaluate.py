"""
Comprehensive Real CIC-IDS-2017 Benchmark & Ablation Suite for BotShield.
Usage: python -m eval.evaluate

Outputs eval/results.json with:
  1. Known 8-class CIC-IDS-2017 classification metrics (Accuracy, Macro-F1, Per-Class PRF1, Confusion Matrix)
  2. Global vs Mondrian split-conformal coverage across alpha + per-class coverage breakdown
  3. Multi-family zero-day open-set recall & OOD AUROC across held-out CIC-IDS-2017 attack families
  4. Leave-One-Family-Out (LOFO) Zero-Day Botnet (ARES) single-flow + temporal-stream benchmark
  5. 5-policy expected cost ablation (Missed Attack Cost vs False Disruption Cost)
  6. Hybrid learning (analyst label + SMOTE-mixup retrain) before/after quantitative validation
"""

import json
import os
import time
import numpy as np
import pandas as pd
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split

from core import model as M
from core.behaviour import BehaviourTracker
from core.loader import CIC_DIR, load_cic_split
from core.response import ACTIONS, DISRUPT, MISS, choose_action
from core.rules import evaluate_rules
from core.schema import DISCRETE_COLS, SEVERITY


def _smote_mixup(
    df_lab: pd.DataFrame, target_n: int, rng: np.random.Generator
) -> pd.DataFrame:
    """Intra-class convex mixup preserving discrete port/flag structure for tiny analyst batches."""
    if len(df_lab) >= target_n:
        return df_lab.sample(target_n, random_state=42).reset_index(drop=True)
    arr = df_lab.values.astype(float)
    cols = list(df_lab.columns)
    n = len(arr)
    out = [arr]
    need = target_n - n
    if n == 1:
        noise = rng.normal(0.0, 0.04, size=(need, arr.shape[1]))
        syn = arr * (1.0 + noise)
        out.append(syn)
    else:
        i1 = rng.integers(0, n, size=need)
        i2 = rng.integers(0, n, size=need)
        lam = rng.uniform(0.0, 1.0, size=(need, 1))
        syn = (1.0 - lam) * arr[i1] + lam * arr[i2]
        # tiny continuous jitter (3% of feature std) on non-discrete columns
        sd = arr.std(axis=0) * 0.03
        for j, c in enumerate(cols):
            if c not in DISCRETE_COLS:
                syn[:, j] += rng.normal(0.0, max(sd[j], 1e-6), size=need)
        out.append(syn)
    res = pd.DataFrame(np.vstack(out), columns=cols)
    for c in DISCRETE_COLS:
        if c in res.columns:
            res[c] = np.round(res[c]).astype(float)
    for c in cols:
        if c not in ("init_win_fwd", "init_win_bwd"):
            res[c] = np.clip(res[c], 0.0, None)
    return res


def run_evaluation():
    t0 = time.time()
    has_cic = os.path.exists(CIC_DIR) and any(
        f.endswith(".csv") for f in os.listdir(CIC_DIR)
    )
    if not has_cic:
        raise RuntimeError("CIC-IDS-2017 CSVs not found.")

    X, y, names, X_un, y_un_str = load_cic_split()
    bundle, (X_te, y_te) = M.train(X, y, names, alpha=0.03, ood_alpha=0.01, seed=42)
    clf = bundle["clf"]

    # Exact calibration split matching M.train for alpha curves
    _, X_tmp, _, y_tmp = train_test_split(
        X, y, test_size=0.4, stratify=y, random_state=42
    )
    X_cal, _, y_cal, _ = train_test_split(
        X_tmp, y_tmp, test_size=0.5, stratify=y_tmp, random_state=42
    )
    P_cal = clf.predict_proba(X_cal)
    P_te = clf.predict_proba(X_te)
    y_pred = P_te.argmax(axis=1)

    # 1. Known Multi-Class Classification Metrics
    rep = classification_report(
        y_te, y_pred, target_names=names, output_dict=True, zero_division=0
    )
    per_class = [
        {
            "class": n,
            "precision": float(rep[n]["precision"]),
            "recall": float(rep[n]["recall"]),
            "f1": float(rep[n]["f1-score"]),
            "support": int(rep[n]["support"]),
        }
        for n in names
    ]

    res = {
        "dataset": "CIC-IDS-2017 (Real)",
        "n_known_total": int(len(X)),
        "n_unseen_total": int(len(X_un)),
        "classes": names,
        "accuracy": float((y_pred == y_te).mean()),
        "macro_f1": float(f1_score(y_te, y_pred, average="macro")),
        "weighted_f1": float(f1_score(y_te, y_pred, average="weighted")),
        "per_class": per_class,
        "confusion": confusion_matrix(y_te, y_pred).tolist(),
    }

    # 2. Global vs Mondrian Coverage across alpha
    cov = []
    for a in [0.01, 0.02, 0.05, 0.1, 0.2, 0.3]:
        qg = M.conformal_q(clf, X_cal, y_cal, a)
        qm = M.mondrian_conformal_q(P_cal, y_cal, len(names), a)
        s_glob = (1.0 - P_te) <= qg
        s_mon = np.column_stack(
            [(1.0 - P_te[:, k]) <= qm[k] for k in range(len(names))]
        )
        cov.append(
            {
                "alpha": a,
                "target": 1.0 - a,
                "coverage": float(s_mon[np.arange(len(y_te)), y_te].mean()),
                "global_coverage": float(s_glob[np.arange(len(y_te)), y_te].mean()),
                "avg_set_size": float(s_mon.sum(1).mean()),
            }
        )
    res["coverage"] = cov

    # Per-class coverage comparison at alpha=0.05 (Mondrian guarantees minority Bot!)
    qg05 = M.conformal_q(clf, X_cal, y_cal, 0.05)
    qm05 = M.mondrian_conformal_q(P_cal, y_cal, len(names), 0.05)
    sg05 = (1.0 - P_te) <= qg05
    sm05 = np.column_stack([(1.0 - P_te[:, k]) <= qm05[k] for k in range(len(names))])
    res["per_class_coverage_05"] = [
        {
            "class": n,
            "target": 0.95,
            "global_cov": float(sg05[y_te == k, k].mean()),
            "mondrian_cov": float(sm05[y_te == k, k].mean()),
        }
        for k, n in enumerate(names)
    ]

    # 3. Multi-Family Zero-Day Open-Set Benchmark
    g_te = M.gate(bundle, X_te)
    g_un = M.gate(bundle, X_un)
    P_un = clf.predict_proba(X_un)

    known_unk_fpr = float(np.mean([g["status"].startswith("unknown") for g in g_te]))
    unseen_is_unk = np.array([g["status"].startswith("unknown") for g in g_un])
    unseen_empty_only = np.array([g["empty_set"] for g in g_un])
    plain_xgb_benign = P_un.argmax(axis=1) == 0

    # OOD AUROC (Known test vs Unseen zero-day attacks)
    anom_te = np.array([g["anom_score"] for g in g_te])
    anom_un = np.array([g["anom_score"] for g in g_un])
    ood_auroc = float(
        roc_auc_score(
            np.concatenate([np.zeros(len(anom_te)), np.ones(len(anom_un))]),
            np.concatenate([anom_te, anom_un]),
        )
    )

    by_family = []
    for fam in sorted(set(y_un_str)):
        m = y_un_str == fam
        by_family.append(
            {
                "family": fam,
                "count": int(m.sum()),
                "plain_xgb_called_benign": float(plain_xgb_benign[m].mean()),
                "empty_set_recall": float(unseen_empty_only[m].mean()),
                "dual_gate_recall": float(unseen_is_unk[m].mean()),
            }
        )

    st_un = (
        pd.Series([g["status"] for g in g_un]).value_counts(normalize=True).to_dict()
    )
    res["open_set"] = {
        "gate_status": st_un,
        "unknown_recall": float(unseen_is_unk.mean()),
        "empty_set_only_recall": float(unseen_empty_only.mean()),
        "plain_xgb_called_benign": float(plain_xgb_benign.mean()),
        "plain_xgb_forced_into_known_attack": float(1.0 - plain_xgb_benign.mean()),
        "known_false_unknown_fpr": known_unk_fpr,
        "ood_auroc": ood_auroc,
        "by_family": by_family,
    }

    # 4. Leave-One-Family-Out (LOFO) Zero-Day Botnet (ARES) Benchmark
    X_no_bot, y_no_bot, names_no_bot, X_bot_only, _ = load_cic_split(
        unseen_families=["Bot"]
    )
    b_lofo, (X_te_nb, y_te_nb) = M.train(
        X_no_bot, y_no_bot, names_no_bot, alpha=0.03, ood_alpha=0.01, seed=42
    )
    P_bot_lofo = b_lofo["clf"].predict_proba(X_bot_only)
    g_te_nb = M.gate(b_lofo, X_te_nb)
    g_bot = M.gate(b_lofo, X_bot_only)

    ben_te_anom = np.array(
        [g_te_nb[i]["anom_score"] for i in range(len(X_te_nb)) if y_te_nb[i] == 0]
    )
    bot_anom = np.array([g["anom_score"] for g in g_bot])
    bot_ood_auroc = float(
        roc_auc_score(
            np.concatenate([np.zeros(len(ben_te_anom)), np.ones(len(bot_anom))]),
            np.concatenate([ben_te_anom, bot_anom]),
        )
    )

    # Stream-level detection with L4 Temporal C2 Beaconing + EWMA risk on 3 infected hosts
    tracker = BehaviourTracker()
    bot_hosts = ["10.0.0.12", "10.0.0.15", "10.0.0.19"]
    c2_ip = "205.174.165.73"
    stream_caught = 0
    for idx in range(min(300, len(X_bot_only))):
        host = bot_hosts[idx % len(bot_hosts)]
        ts_sim = 1000.0 + (idx // len(bot_hosts)) * 1.5
        row = X_bot_only.iloc[idx].to_dict()
        g_i = g_bot[idx]
        st_i, cls_i = g_i["status"], g_i["cls"]
        rule, r_cls, _ = evaluate_rules(row, names_no_bot)
        if r_cls is not None:
            st_i, cls_i = "known", r_cls
        flags, _ = tracker.update(host, c2_ip, ts_sim, row)
        if flags and not (st_i == "known" and cls_i > 0):
            if st_i in ("known", "ambiguous", "unknown_suspect"):
                st_i = "unknown_attack"
                cls_i = -1
        tracker.record_outcome(host, st_i, cls_i, g_i["anom_score"], flags, bool(rule))
        if st_i.startswith("unknown") or (st_i == "known" and cls_i > 0):
            stream_caught += 1

    res["lofo_botnet"] = {
        "n_bot_flows": int(len(X_bot_only)),
        "plain_xgb_called_benign": float((P_bot_lofo.argmax(1) == 0).mean()),
        "single_flow_ood_auroc": bot_ood_auroc,
        "single_flow_gate_recall": float(
            np.mean([g["status"].startswith("unknown") for g in g_bot])
        ),
        "stream_temporal_recall": float(stream_caught / min(300, len(X_bot_only))),
    }

    # 5. 5-Policy Expected Cost Ablation on Mixed Traffic with Realistic Host Criticalities
    rng = np.random.default_rng(7)
    X_mix = pd.concat([X_te, X_un], ignore_index=True)
    y_mix_true = np.concatenate([y_te, np.full(len(X_un), -1)])
    y_mix_str = np.concatenate([[names[t] for t in y_te], y_un_str])
    # Enterprise traffic mix: 25% critical servers (3.5x), 55% workstations (1.0x), 20% IoT (0.6x)
    crits = rng.choice([3.5, 1.0, 0.6], size=len(X_mix), p=[0.25, 0.55, 0.20])

    g_mix = g_te + g_un
    P_mix = np.vstack([P_te, P_un])

    def eval_policy(policy_fn):
        miss_cost = 0.0
        disrupt_cost = 0.0
        for i in range(len(X_mix)):
            act = policy_fn(i)
            a_idx = ACTIONS.index(act)
            t = y_mix_true[i]
            if t == 0:
                disrupt_cost += float(DISRUPT[a_idx] * crits[i])
            else:
                sev = SEVERITY.get(y_mix_str[i], 1.1)
                miss_cost += float(MISS[a_idx] * sev)
        return {
            "total": float(miss_cost + disrupt_cost),
            "missed_attack": float(miss_cost),
            "false_disruption": float(disrupt_cost),
        }

    policies = {
        "Log Only (do nothing)": lambda i: "log",
        "Plain XGBoost + Always Block": lambda i: (
            "log" if P_mix[i].argmax() == 0 else "block"
        ),
        "Plain XGBoost + Cost-Aware": lambda i: choose_action(
            P_mix[i], "known", names, criticality=crits[i]
        )[0],
        "Conformal Empty-Set Only + Cost-Aware": lambda i: choose_action(
            P_mix[i],
            "unknown_attack"
            if g_mix[i]["empty_set"]
            else ("ambiguous" if g_mix[i]["set_size"] > 1 else "known"),
            names,
            criticality=crits[i],
        )[0],
        "OURS: Mondrian + OOD + Cost-Aware": lambda i: choose_action(
            g_mix[i]["proba"],
            g_mix[i]["status"],
            names,
            criticality=crits[i],
            set_classes=g_mix[i]["set_classes"],
            anom_score=g_mix[i]["anom_score"],
        )[0],
    }
    res["cost_breakdown"] = {k: eval_policy(fn) for k, fn in policies.items()}
    res["cost"] = {k: v["total"] for k, v in res["cost_breakdown"].items()}
    res["n_flows"] = int(len(X_mix))

    # 6. Hybrid Learning Retrain Experiment (label 35 DoS slowloris + 35 Web Attack - XSS -> retrain -> eval remaining)
    slow_mask = y_un_str == "DoS slowloris"
    xss_mask = y_un_str == "Web Attack - XSS"
    X_slow = X_un[slow_mask].reset_index(drop=True)
    X_xss = X_un[xss_mask].reset_index(drop=True)

    n_lab = 35
    X_slow_shuf = X_slow.sample(frac=1.0, random_state=42).reset_index(drop=True)
    X_xss_shuf = X_xss.sample(frac=1.0, random_state=42).reset_index(drop=True)
    X_slow_lab, X_slow_hold = X_slow_shuf.iloc[:n_lab], X_slow_shuf.iloc[n_lab:]
    X_xss_lab, X_xss_hold = X_xss_shuf.iloc[:n_lab], X_xss_shuf.iloc[n_lab:]

    # Before retrain: known-class recall on holdout is 0% (all flagged unknown or misclassified)
    g_slow_pre = M.gate(bundle, X_slow_hold)
    g_xss_pre = M.gate(bundle, X_xss_hold)

    aug_slow = _smote_mixup(X_slow_lab, 600, np.random.default_rng(1))
    aug_xss = _smote_mixup(X_xss_lab, 600, np.random.default_rng(2))

    names_ret = list(names) + ["DoS slowloris", "Web Attack - XSS"]
    X_ret = pd.concat([X, aug_slow, aug_xss], ignore_index=True)
    y_ret = np.concatenate(
        [
            y,
            np.full(len(aug_slow), names_ret.index("DoS slowloris")),
            np.full(len(aug_xss), names_ret.index("Web Attack - XSS")),
        ]
    )
    b_ret, (X_te_ret, y_te_ret) = M.train(
        X_ret, y_ret, names_ret, alpha=0.03, ood_alpha=0.01, seed=42, version=2
    )

    g_slow_post = M.gate(b_ret, X_slow_hold)
    g_xss_post = M.gate(b_ret, X_xss_hold)
    slow_idx = names_ret.index("DoS slowloris")
    xss_idx = names_ret.index("Web Attack - XSS")

    res["hybrid_retrain"] = {
        "n_labelled_per_family": n_lab,
        "slowloris_holdout_n": int(len(X_slow_hold)),
        "xss_holdout_n": int(len(X_xss_hold)),
        "before_slowloris_flagged_unknown": float(
            np.mean([g["status"].startswith("unknown") for g in g_slow_pre])
        ),
        "before_xss_flagged_unknown": float(
            np.mean([g["status"].startswith("unknown") for g in g_xss_pre])
        ),
        "after_slowloris_known_recall": float(
            np.mean([g["cls"] == slow_idx for g in g_slow_post])
        ),
        "after_slowloris_detected_any_threat": float(
            np.mean(
                [
                    (g["cls"] > 0) or g["status"].startswith("unknown")
                    for g in g_slow_post
                ]
            )
        ),
        "after_xss_known_recall": float(
            np.mean([g["cls"] == xss_idx for g in g_xss_post])
        ),
        "after_xss_detected_any_threat": float(
            np.mean(
                [
                    (g["cls"] > 0) or g["status"].startswith("unknown")
                    for g in g_xss_post
                ]
            )
        ),
        "known_accuracy_after": float(
            (b_ret["clf"].predict(X_te_ret) == y_te_ret).mean()
        ),
    }
    res["eval_seconds"] = round(time.time() - t0, 2)

    os.makedirs("eval", exist_ok=True)
    with open("eval/results.json", "w") as f:
        json.dump(res, f, indent=2)
    print(
        json.dumps(
            {
                "accuracy": res["accuracy"],
                "macro_f1": res["macro_f1"],
                "open_set_unknown_recall": res["open_set"]["unknown_recall"],
                "open_set_ood_auroc": res["open_set"]["ood_auroc"],
                "lofo_botnet": res["lofo_botnet"],
                "cost": res["cost"],
                "hybrid_retrain": res["hybrid_retrain"],
                "eval_seconds": res["eval_seconds"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    run_evaluation()
