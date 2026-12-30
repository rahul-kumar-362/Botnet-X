"""Research-only portable predictors. Never unpickle files received from Colab."""

import json
from pathlib import Path

import numpy as np
from sklearn.mixture import GaussianMixture
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

from core.schema import KNOWN_CLASSES
from training import dataset
from training.dataset import digest

# This schema belongs to offline comparisons only. Keep the live registry unchanged.
PROFILES = {**dataset.PROFILES, "flows4": ["protocol", "port", "seconds", "packets"]}


def save(bundle, folder, profile):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=False)
    bundle["clf"].save_model(folder / "classifier.ubj")
    g = bundle["gmm"]
    scale = bundle["scaler"]
    np.savez_compressed(
        folder / "gate.npz",
        reference=bundle["nn"]._fit_X,
        mean=scale.mean_,
        scale=scale.scale_,
        var=scale.var_,
        weights=g.weights_,
        centers=g.means_,
        precision=g.precisions_cholesky_,
        cov=g.covariances_,
        stats=bundle["ood_stats"],
        sorted_scores=bundle["a_cal_sorted"],
        q=[bundle["q_mon"][i] for i in range(len(KNOWN_CLASSES))],
        alpha=bundle["ood_alpha"],
    )
    manifest = {
        "format": "bx06-shadow-1",
        "profile": profile,
        "features": bundle["features"],
        "labels": bundle["class_names"],
        "files": {k: digest(folder / k) for k in ("classifier.ubj", "gate.npz")},
    }
    (folder / "manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )


def load(folder, profile):
    folder = Path(folder)
    meta = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    if (
        meta.get("format") != "bx06-shadow-1"
        or meta["profile"] != profile
        or meta["features"] != PROFILES[profile]
        or meta["labels"] != KNOWN_CLASSES
        or any(
            digest(folder / name) != meta["files"][name]
            for name in ("classifier.ubj", "gate.npz")
        )
    ):
        raise ValueError("Incompatible or damaged candidate")
    clf = XGBClassifier(device="cpu", n_jobs=1)
    clf.load_model(folder / "classifier.ubj")
    clf.set_params(device="cpu", n_jobs=1)
    if clf.get_booster().feature_names != meta["features"] or clf.n_classes_ != len(
        KNOWN_CLASSES
    ):
        raise ValueError("Wrong classifier schema")
    with np.load(folder / "gate.npz", allow_pickle=False) as z:
        a = {k: z[k] for k in z.files}
    size = len(PROFILES[profile])
    if (
        not all(np.isfinite(t).all() for t in a.values())
        or len(a["q"]) != len(KNOWN_CLASSES)
        or a["reference"].shape[1] != size
        or np.any(a["scale"] <= 0)
        or np.any(np.diff(a["sorted_scores"]) < 0)
    ):
        raise ValueError("Invalid candidate gate")
    scale = StandardScaler()
    scale.mean_, scale.scale_, scale.var_, scale.n_features_in_ = (
        a["mean"],
        a["scale"],
        a["var"],
        size,
    )
    g = GaussianMixture(n_components=len(a["weights"]), covariance_type="diag")
    g.means_, g.weights_, g.precisions_cholesky_, g.covariances_ = (
        a["centers"],
        a["weights"],
        a["precision"],
        a["cov"],
    )
    g.n_features_in_ = size
    nn = NearestNeighbors(n_neighbors=5, algorithm="kd_tree", n_jobs=1).fit(
        a["reference"]
    )
    return {
        "clf": clf,
        "scaler": scale,
        "nn": nn,
        "gmm": g,
        "features": meta["features"],
        "class_names": KNOWN_CLASSES,
        "q_mon": dict(enumerate(a["q"])),
        "ood_stats": a["stats"],
        "a_cal_sorted": a["sorted_scores"],
        "ood_alpha": float(a["alpha"]),
    }
