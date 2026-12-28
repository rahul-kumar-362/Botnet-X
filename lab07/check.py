"""Audit the three disjoint datasets before distributing a research run."""

import argparse
import numpy as np
from pathlib import Path
from .prepare import hashes, FEATURES, validate
from .probes import read
from .compare import compare
from .fit import inputs
from .audit import sha, save


def run(folder, models=None):
    real, y, p, ids, s, sy = inputs(folder)
    if (
        [len(ids[k]) for k in ("fit", "cal", "known", "monday", "unseen")]
        != [600000, 135000, 135000, 100000, 30000]
        or len(real) != 1000000
        or len(s) != 300000
    ):
        raise ValueError("Row count mismatch")
    with np.load(folder / "synthetic.npz", allow_pickle=False) as z:
        if not np.all((z["factor"] >= 0.8) & (z["factor"] <= 1.25)):
            raise ValueError("Scaling")
        for k in [
            "dst_port",
            "fwd_pkts",
            "bwd_pkts",
            "fwd_bytes",
            "bwd_bytes",
            "init_win_fwd",
            "init_win_bwd",
        ]:
            if not np.array_equal(real[k].to_numpy()[z["parent"]], s[k].to_numpy()):
                raise ValueError("Parent mismatch")
    d = read(folder / "stress.npz")
    if len(d) != 100000 or not validate(d[FEATURES], d.protocol).all():
        raise ValueError("Stress sample")
    if not np.array_equal(d.protocol == 17, d.capture_state == "datagram"):
        raise ValueError("Protocol")
    for k in [k for k in d.columns if k.endswith("_cnt")]:
        if (
            not (d[k].between(0, d.fwd_pkts + d.bwd_pkts) & (d[k] % 1 == 0)).all()
            or d.loc[d.protocol == 17, k].any()
        ):
            raise ValueError("Flag counts")
    a = d[d.capture_state == "unanswered"]
    if not (
        (a.syn_cnt == a.fwd_pkts)
        & (a.ack_cnt == 0)
        & (a.bwd_pkts == 0)
        & (a.fwd_bytes + a.bwd_bytes == 0)
    ).all():
        raise ValueError("Unanswered state")
    h = hashes(d)
    if len(np.unique(h)) != len(d) or np.isin(h, np.r_[hashes(real), hashes(s)]).any():
        raise ValueError("Stress overlap")
    info = dict(
        sha256={
            k: sha(folder / k) for k in ["real.npz", "synthetic.npz", "stress.npz"]
        },
        rows={k: len(v) for k, v in ids.items()},
        synthetic=len(s),
        stress=len(d),
        stress_distinct=len(np.unique(h)),
        stress_train_matches=0,
        real_synthetic_matches=0,
    )
    save(folder / "validation.json", info)
    print(info, flush=True)
    if models:
        out = compare(d, d.protocol.to_numpy(), d.capture_state.to_numpy(), models)
        for k in ("unanswered", "refused"):
            if out["profiles"]["guard"]["by_state"][k]["benign"]:
                raise ValueError("Guard failed")
        out.update(format="bx07-stress", distinct=len(np.unique(h)), overlap=0)
        save(models / "stress-report.json", out)


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--data", type=Path, default=Path("assets07"))
    a.add_argument("--models", type=Path)
    args = a.parse_args()
    run(args.data, args.models)
