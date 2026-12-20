"""
5-Layer Hybrid Detection & Risk-Adaptive Response Pipeline:
  L1: Fast-path signature rules (core/rules.py)
  L2: XGBoost + Mondrian split-conformal prediction sets (core/model.py)
  L3: Multi-view conformalized OOD manifold gate (5-NN + GMM p-value)
  L4: Per-host sliding-window temporal behaviour & EWMA host risk (core/behaviour.py)
  L5: Bayesian cost-aware risk-adaptive response (core/response.py)
"""

import time
import pandas as pd

from core import model as M
from core.behaviour import BehaviourTracker
from core.response import choose_action
from core.rules import evaluate_rules


class Engine:
    def __init__(self, bundle, criticality=None):
        self.b = bundle
        self.tracker = BehaviourTracker()
        self.crit_overrides = criticality or {}

    def set_model(self, bundle):
        self.b = bundle

    def process(
        self,
        flow: dict,
        src: str,
        dst: str,
        ts: float | None = None,
        truth: str | None = None,
    ) -> dict:
        ts = ts or time.time()
        names = self.b["class_names"]
        feats = self.b["features"]
        row = {f: float(flow[f]) for f in feats}
        X = pd.DataFrame([row])[feats]

        # L2 + L3: XGBoost + Mondrian conformal set + OOD p-value
        g = M.gate(self.b, X)[0]
        status = g["status"]
        cls = g["cls"]
        proba = g["proba"]
        set_size = g["set_size"]
        set_classes = g["set_classes"]
        ood_pval = g["ood_pval"]
        anom_score = g["anom_score"]

        reasons = []
        # L1: Deterministic rules
        rule, rule_cls, rule_reasons = evaluate_rules(row, names)
        reasons.extend(rule_reasons)
        if rule_cls is not None:
            status = "known"
            cls = rule_cls
        elif rule and status in ("known", "ambiguous") and cls <= 0:
            # Signature triggered on a flow XGBoost thought was benign -> elevate to unknown_attack
            status = "unknown_attack"
            cls = -1

        # L4: Temporal per-host behaviour + EWMA risk context
        behaviour, prev_risk = self.tracker.update(src, dst, ts, row)
        if behaviour:
            reasons.append("L4 Behaviour: " + " + ".join(behaviour))
            if not (status == "known" and cls > 0):
                # Persistent C2 beaconing / port sweep / slow_http / exfil promotes stealthy or suspect flows
                if status in ("known", "ambiguous", "unknown_suspect"):
                    status = "unknown_attack"
                    cls = -1

        if status == "known":
            label = names[cls]
            if rule_cls is None:
                reasons.append(
                    f"Mondrian prediction set contains {label} (p_ood={ood_pval:.3f})"
                )
        elif status == "ambiguous":
            label = names[cls] + "?"
            reasons.append(f"L2 Mondrian Conformal: |C(x)|={set_size} {set_classes}")
        elif status == "unknown_attack":
            label = "UNKNOWN_ATTACK"
            if g["ood_triggered"]:
                reasons.append(
                    f"L3 OOD Gate: outside known manifold (p_ood={ood_pval:.4f}, anom={anom_score:.2f})"
                )
            elif g["empty_set"]:
                reasons.append(
                    f"L2/L3 Gate: empty conformal set |C(x)|=0 (p_ood={ood_pval:.3f})"
                )
        else:
            label = "UNKNOWN_SUSPECT"
            reasons.append(
                f"L2 Gate: empty conformal set |C(x)|=0, borderline manifold (p_ood={ood_pval:.3f})"
            )

        # Update persistent host EWMA risk
        host_risk = self.tracker.record_outcome(
            src, status, cls, anom_score, behaviour, bool(rule)
        )

        # L5: Bayesian cost-aware risk-adaptive action
        # Protect critical destination servers (and critical source servers if misbehaving)
        crit_dst = self.crit_overrides.get(dst, 1.0)
        crit_src = self.crit_overrides.get(src, 1.0)
        crit = max(crit_dst, crit_src)

        action, cost = choose_action(
            proba=proba,
            status=status,
            class_names=names,
            criticality=crit,
            set_classes=set_classes,
            anom_score=anom_score,
            host_risk=host_risk,
        )
        conf = float(proba.max())
        rec = dict(
            ts=ts,
            src=src,
            dst=dst,
            dport=int(row.get("dst_port", 0)),
            status=status,
            label=label,
            confidence=conf,
            set_size=set_size,
            set_classes=set_classes,
            ood_pval=ood_pval,
            anom_score=anom_score,
            host_risk=host_risk,
            criticality=crit,
            action=action,
            reason="; ".join(reasons),
            rule=rule,
            behaviour=behaviour,
            costs=[float(c) for c in cost],
            features={k: float(v) for k, v in row.items()},
            truth=truth,
            model_version=int(self.b.get("version", 1)),
        )
        return rec
