"""
Detection Model: XGBoost + Mondrian Split-Conformal Prediction + Log-Standardized kNN+GMM OOD Gate.

Mathematical guarantees & pipeline:
  1. Supervised classifier: XGBClassifier produces raw class probabilities P(y=k | x).
  2. Mondrian Conformal Calibration (class-conditional):
       s(x, k) = 1 - P(y=k | x)
       q_k = Quantile_{(1-alpha)}( {s(x_i, k) : y_i = k in D_cal} )
     Prediction set C(x) = { k : 1 - P(y=k | x) <= q_k } targets per-class coverage under exchangeability; rare-class fallback is heuristic.
  3. Multi-View Conformalized OOD Gate:
     On signed-log1p standardized features z = StandardScaler(sign(x)*log1p(|x|)):
       * 5-NN Euclidean manifold distance (log1p(d_kNN)) -> catches geometric/structural OOD
       * Diagonal GMM negative log-likelihood -> catches density-shift OOD
     Combined z-score a(x) yields an empirical calibration tail rank:
       p_ood(x) = (1 + #{i in D_cal : a_i >= a(x)}) / (|D_cal| + 1)
  4. Native TreeSHAP (XGBoost pred_contribs=True) provides per-flow feature attribution.
"""

from pathlib import Path
from tempfile import TemporaryDirectory

import joblib
import numpy as np
import xgboost as xgb
from sklearn.decomposition import PCA
from sklearn.mixture import GaussianMixture
from sklearn.model_selection import train_test_split
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

MODEL_PATH = "models/model.pkl"
BASELINE_MODEL_PATH = "models/baseline_model.pkl"


def _log_xform(X) -> np.ndarray:
    arr = X.values if hasattr(X, "values") else np.asarray(X, dtype=float)
    arr = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)
    return np.sign(arr) * np.log1p(np.abs(arr))


def conformal_q(clf, X_cal, y_cal, alpha: float) -> float:
    """Global split-conformal quantile threshold."""
    p = clf.predict_proba(X_cal)
    s = 1.0 - p[np.arange(len(y_cal)), y_cal]
    n = len(s)
    level = min(1.0, np.ceil((n + 1) * (1.0 - alpha)) / n)
    return float(np.quantile(s, level, method="higher"))


def mondrian_conformal_q(
    P_cal: np.ndarray, y_cal: np.ndarray, n_classes: int, alpha: float
) -> dict[int, float]:
    """Class-conditional (Mondrian) split-conformal quantiles for finite-sample per-class coverage."""
    s_all = 1.0 - P_cal[np.arange(len(y_cal)), y_cal]
    n_tot = len(s_all)
    lvl_glob = min(1.0, np.ceil((n_tot + 1) * (1.0 - alpha)) / n_tot)
    q_glob = float(np.quantile(s_all, lvl_glob, method="higher"))
    q_mon = {}
    for k in range(n_classes):
        sk = s_all[y_cal == k]
        nk = len(sk)
        if nk >= 15:
            lvl = min(1.0, np.ceil((nk + 1) * (1.0 - alpha)) / nk)
            q_mon[k] = float(np.quantile(sk, lvl, method="higher"))
        elif nk > 0:
            qk = float(np.max(sk))
            q_mon[k] = float(0.6 * qk + 0.4 * q_glob)
        else:
            q_mon[k] = q_glob
    return q_mon


def train(
    X,
    y,
    class_names,
    alpha: float = 0.03,
    ood_alpha: float = 0.01,
    seed: int = 42,
    version: int = 1,
):
    X_tr, X_tmp, y_tr, y_tmp = train_test_split(
        X, y, test_size=0.4, stratify=y, random_state=seed
    )
    X_cal, X_te, y_cal, y_te = train_test_split(
        X_tmp, y_tmp, test_size=0.5, stratify=y_tmp, random_state=seed
    )

    bundle = fit_partition(
        X_tr,
        y_tr,
        X_cal,
        y_cal,
        class_names,
        alpha=alpha,
        ood_alpha=ood_alpha,
        seed=seed,
        version=version,
    )
    return bundle, (X_te, y_te)


def fit_partition(
    X_tr,
    y_tr,
    X_cal,
    y_cal,
    class_names,
    *,
    device="cpu",
    alpha=0.03,
    ood_alpha=0.01,
    seed=42,
    version=1,
):
    """Train on an explicit partition. The test and held-out inputs never enter this API."""
    import json

    if device not in ("cuda", "cpu"):
        raise ValueError("Choose cpu or cuda")
    if not X_tr.columns.equals(X_cal.columns):
        raise ValueError("Training and calibration schemas must match")
    clf = XGBClassifier(
        n_estimators=220,
        max_depth=6,
        learning_rate=0.1,
        eval_metric="mlogloss",
        n_jobs=2,
        tree_method="hist",
        device=device,
        random_state=seed,
    ).fit(X_tr, y_tr)
    actual = json.loads(clf.get_booster().save_config())["learner"]["generic_param"][
        "device"
    ]
    if actual.split(":")[0] != device:
        raise RuntimeError(
            f"Requested {device} but XGBoost used {actual}. Check the runtime or choose CPU."
        )
    # Keep calibration and exported model scoring on the same local CPU path.
    clf.set_params(device="cpu")

    P_cal = clf.predict_proba(X_cal)
    q_mon = mondrian_conformal_q(P_cal, y_cal, len(class_names), alpha)
    q_glob = conformal_q(clf, X_cal, y_cal, alpha)

    # Log-standardized feature representation for manifold OOD & 2D PCA
    L_tr = _log_xform(X_tr)
    L_cal = _log_xform(X_cal)
    scaler = StandardScaler().fit(L_tr)
    Z_tr = scaler.transform(L_tr)
    Z_cal = scaler.transform(L_cal)

    rng = np.random.default_rng(seed)
    sub_idx = []
    for k in range(len(class_names)):
        ik = np.where(y_tr == k)[0]
        if len(ik) > 0:
            sub_idx.append(rng.choice(ik, min(len(ik), 1200), replace=False))
    sub_idx = np.concatenate(sub_idx)
    Z_sub = Z_tr[sub_idx]
    y_sub = y_tr[sub_idx]

    nn = NearestNeighbors(n_neighbors=5, algorithm="kd_tree", n_jobs=2).fit(Z_sub)
    gmm = GaussianMixture(
        n_components=min(16, max(4, len(class_names) * 2)),
        covariance_type="diag",
        random_state=seed,
    ).fit(Z_sub)

    d_cal = np.log1p(nn.kneighbors(Z_cal)[0].mean(axis=1))
    g_cal = -gmm.score_samples(Z_cal)
    d_mu, d_sd = float(d_cal.mean()), float(d_cal.std() + 1e-8)
    g_mu, g_sd = float(g_cal.mean()), float(g_cal.std() + 1e-8)
    a_cal = 0.65 * ((d_cal - d_mu) / d_sd) + 0.35 * ((g_cal - g_mu) / g_sd)
    a_cal_sorted = np.sort(a_cal)

    pca = PCA(n_components=2, random_state=seed).fit(Z_sub)
    Z2 = pca.transform(Z_sub)
    centroids_2d = {
        class_names[k]: [
            float(Z2[y_sub == k, 0].mean()),
            float(Z2[y_sub == k, 1].mean()),
        ]
        for k in range(len(class_names))
        if (y_sub == k).any()
    }

    # Ultra-fast single-flow inference on Windows (no parallel pool overhead)
    clf.set_params(n_jobs=1)
    nn.n_jobs = 1

    bundle = dict(
        clf=clf,
        q=q_glob,
        q_mon=q_mon,
        scaler=scaler,
        nn=nn,
        gmm=gmm,
        ood_stats=(d_mu, d_sd, g_mu, g_sd),
        a_cal_sorted=a_cal_sorted,
        pca=pca,
        centroids_2d=centroids_2d,
        alpha=alpha,
        ood_alpha=ood_alpha,
        class_names=list(class_names),
        features=list(X_tr.columns),
        trained_on=actual,
        version=version,
    )
    return bundle


def save(bundle, path: str = MODEL_PATH):
    """Persist the classifier in native UBJSON, not an XGBoost memory snapshot."""
    payload = dict(bundle)
    clf = payload.pop("clf")
    with TemporaryDirectory() as tmp:
        native = Path(tmp) / "classifier.ubj"
        clf.save_model(native)
        payload["classifier_ubj"] = native.read_bytes()
    joblib.dump(payload, path, compress=3)


def load(path: str = MODEL_PATH):
    """Load only trusted local bundles; retain support for older checkpoints."""
    payload = joblib.load(path)
    if "classifier_ubj" in payload:
        clf = XGBClassifier(n_jobs=1)
        clf.load_model(bytearray(payload.pop("classifier_ubj")))
        payload["clf"] = clf
    return payload


def ood_scores(bundle, X) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Compute (ood_pval, anom_score_0_1, pca_2d) for input flows."""
    Xf = X[bundle["features"]] if hasattr(X, "columns") else X
    Z = bundle["scaler"].transform(_log_xform(Xf))
    return reference_scores(bundle, Z)


def reference_scores(bundle, Z):
    """Score standardized coordinates against the unchanged fitted reference."""
    d_s = np.log1p(bundle["nn"].kneighbors(Z)[0].mean(axis=1))
    g_s = -bundle["gmm"].score_samples(Z)
    d_mu, d_sd, g_mu, g_sd = bundle["ood_stats"]
    a = 0.65 * ((d_s - d_mu) / d_sd) + 0.35 * ((g_s - g_mu) / g_sd)
    cal_sorted = bundle["a_cal_sorted"]
    idx_pos = np.searchsorted(cal_sorted, a, side="left")
    ge = len(cal_sorted) - idx_pos
    pval = (1.0 + ge) / (len(cal_sorted) + 1.0)
    anom = 1.0 / (1.0 + np.exp(np.clip(1 - a, -80, 80)))
    pca_2d = bundle["pca"].transform(Z) if "pca" in bundle else np.zeros((len(Z), 2))
    return pval, anom, pca_2d


def gate(bundle, X) -> list[dict]:
    """Run Mondrian conformal + log-standardized kNN+GMM OOD gate on flows X."""
    X_df = X[bundle["features"]] if hasattr(X, "columns") else X
    P = bundle["clf"].predict_proba(X_df)
    names = bundle["class_names"]
    q_mon = bundle["q_mon"]
    sets = np.column_stack([(1.0 - P[:, k]) <= q_mon[k] for k in range(len(names))])
    sizes = sets.sum(axis=1)
    pvals, anoms, _ = ood_scores(bundle, X_df)
    ood_alpha = bundle.get("ood_alpha", 0.01)

    out = []
    for i in range(len(P)):
        sz = int(sizes[i])
        pv = float(pvals[i])
        an = float(anoms[i])
        empty_set = sz == 0
        ood_trig = pv < ood_alpha
        set_classes = [names[k] for k in range(len(names)) if sets[i, k]]

        if empty_set or ood_trig:
            st = "unknown_attack" if (ood_trig or pv < 0.15) else "unknown_suspect"
            c = -1
        elif sz == 1:
            st = "known"
            c = int(np.argmax(sets[i]))
        else:
            st = "ambiguous"
            c = int(P[i].argmax())

        out.append(
            dict(
                status=st,
                cls=c,
                proba=P[i],
                set_size=sz,
                set_classes=set_classes,
                ood_pval=pv,
                anom_score=an,
                empty_set=empty_set,
                ood_triggered=ood_trig,
            )
        )
    return out


def explain(bundle, x_row):
    """Native XGBoost TreeSHAP contributions for one flow, for its top predicted class."""
    clf = bundle["clf"]
    Xf = x_row[bundle["features"]]
    d = xgb.DMatrix(Xf)
    contrib = clf.get_booster().predict(d, pred_contribs=True)
    k = int(clf.predict_proba(Xf)[0].argmax())
    if contrib.ndim == 3:
        vals = contrib[0][k][:-1]
    else:
        vals = contrib[0][:-1]
    return k, dict(zip(bundle["features"], [float(v) for v in vals]))
