"""
Layer 5: Bayesian Cost-Aware, Risk-Adaptive Response Engine.

Chooses optimal containment action minimizing expected operational + security loss:
    a* = argmin_{a in A} sum_{c in {0..K}} P_tilde(c | x, h) * L[a, c; kappa_dst, R_src]
"""

import numpy as np
from core.schema import SEVERITY

ACTIONS = ["log", "rate_limit", "quarantine", "block"]
DISRUPT = np.array([0.0, 2.0, 6.0, 10.0])  # operational harm to a benign flow
MISS = np.array([10.0, 6.0, 2.0, 0.0])  # security harm of letting an attack pass
UNKNOWN = np.array(
    [10.0, 4.4, 1.2, 3.1]
)  # unknown threat: quarantine optimal on clients, rate_limit on critical servers


def loss_matrix(
    class_names: list[str], criticality: float = 1.0, host_risk: float = 0.0
) -> np.ndarray:
    K = len(class_names)
    L = np.zeros((len(ACTIONS), K + 1))
    L[:, 0] = DISRUPT * float(criticality)
    risk_mult = 1.0 + 0.5 * float(np.clip(host_risk, 0.0, 1.0))
    for c in range(1, K):
        L[:, c] = MISS * SEVERITY.get(class_names[c], 1.0) * risk_mult
    L[:, K] = UNKNOWN * risk_mult
    return L


def build_posterior(
    proba: np.ndarray,
    status: str,
    class_names: list[str],
    set_classes: list[str] | None = None,
    anom_score: float = 0.5,
    host_risk: float = 0.0,
) -> np.ndarray:
    """Construct the risk-calibrated state posterior P_tilde over K known classes + 1 UNKNOWN state."""
    K = len(class_names)
    p = np.zeros(K + 1, dtype=float)
    proba = np.asarray(proba, dtype=float)

    if status == "known":
        p[:K] = proba
    elif status == "ambiguous":
        if set_classes:
            mask = np.array([1.0 if n in set_classes else 0.0 for n in class_names])
            masked = proba * mask
            p[:K] = masked / masked.sum() if masked.sum() > 0 else proba
        else:
            p[:K] = proba
    elif status == "unknown_attack":
        w_unk = float(np.clip(0.72 + 0.25 * anom_score + 0.15 * host_risk, 0.72, 0.99))
        p[K] = w_unk
        p[0] = 1.0 - w_unk
    else:  # unknown_suspect (empty conformal set, moderate manifold score)
        w_unk = float(np.clip(0.58 + 0.25 * anom_score + 0.15 * host_risk, 0.58, 0.90))
        p[K] = w_unk
        p[0] = 1.0 - w_unk

    s = p.sum()
    if s > 0:
        p /= s
    return p


def choose_action(
    proba: np.ndarray,
    status: str,
    class_names: list[str],
    criticality: float = 1.0,
    set_classes: list[str] | None = None,
    anom_score: float = 0.5,
    host_risk: float = 0.0,
) -> tuple[str, np.ndarray]:
    p = build_posterior(proba, status, class_names, set_classes, anom_score, host_risk)
    L = loss_matrix(class_names, criticality=criticality, host_risk=host_risk)
    cost = L @ p
    return ACTIONS[int(cost.argmin())], cost
