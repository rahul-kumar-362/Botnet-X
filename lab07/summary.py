"""Offline numeric summary functions from Botnet-X 0.6 capture.py."""

import numpy as np


def _empty_flow():
    return dict(
        src=None,
        dst=None,
        sport=0,
        dport=0,
        t=[],
        ft=[],
        bt=[],
        f_lens=[],
        b_lens=[],
        fin=0,
        syn=0,
        rst=0,
        psh=0,
        ack=0,
        urg=0,
        win_fwd=-1,
        win_bwd=-1,
        initial_syn=False,
        reverse_syn_ack=False,
        reverse_rst=False,
    )


def _stat_list(arr):
    if not arr:
        return 0.0, 0.0, 0.0, 0.0
    a = np.asarray(arr, dtype=float)
    return float(a.max()), float(a.min()), float(a.mean()), float(a.std())


def _iat_stats(times):
    if len(times) < 2:
        return 0.0, 0.0, 0.0, 0.0
    gaps = np.diff(np.sort(np.asarray(times, dtype=float)))
    return float(gaps.mean()), float(gaps.std()), float(gaps.max()), float(gaps.min())


def summarize(f, end="partial"):
    t = np.asarray(f["t"], dtype=float)
    dur = max(float(t.max() - t.min()), 1e-3)
    fp, bp = len(f["f_lens"]), len(f["b_lens"])
    fb, bb = float(sum(f["f_lens"])), float(sum(f["b_lens"]))
    n_tot = max(fp + bp, 1)
    tb = fb + bb

    fmax, fmin, fmean, fstd = _stat_list(f["f_lens"])
    bmax, bmin, bmean, bstd = _stat_list(f["b_lens"])
    imean, istd, imax, imin = _iat_stats(f["t"])
    fimean, fistd, _, _ = _iat_stats(f["ft"])
    bimean, bistd, _, _ = _iat_stats(f["bt"])

    feats = dict(
        dst_port=f["dport"],
        duration=dur,
        fwd_pkts=fp,
        bwd_pkts=bp,
        fwd_bytes=fb,
        bwd_bytes=bb,
        fwd_pkt_max=fmax,
        fwd_pkt_min=fmin,
        fwd_pkt_mean=fmean,
        fwd_pkt_std=fstd,
        bwd_pkt_max=bmax,
        bwd_pkt_min=bmin,
        bwd_pkt_mean=bmean,
        bwd_pkt_std=bstd,
        pkt_rate=n_tot / dur,
        byte_rate=tb / dur,
        iat_mean=imean,
        iat_std=istd,
        iat_max=imax,
        iat_min=imin,
        fwd_iat_mean=fimean,
        fwd_iat_std=fistd,
        bwd_iat_mean=bimean,
        bwd_iat_std=bistd,
        fin_cnt=f["fin"],
        syn_cnt=f["syn"],
        rst_cnt=f["rst"],
        psh_cnt=f["psh"],
        ack_cnt=f["ack"],
        urg_cnt=f["urg"],
        avg_pkt_size=tb / n_tot,
        bytes_ratio=fb / (bb + 1.0),
        init_win_fwd=f["win_fwd"],
        init_win_bwd=f["win_bwd"],
    )
    state = "datagram" if f["proto"] == "UDP" else "partial"
    if f["proto"] == "TCP" and f["initial_syn"]:
        if f["reverse_syn_ack"]:
            state = "responded"
        elif f["reverse_rst"]:
            state = "refused"
        elif end == "idle" and bp == 0 and fp == f["syn"] and f["ack"] == 0 and fb == 0:
            state = "unanswered"
    return dict(
        src=f["src"],
        dst=f["dst"],
        features=feats,
        proto=f["proto"],
        collector="scapy",
        **({"first_flags": f["first_flags"]} if "first_flags" in f else {}),
        capture_state=state,
        ts=float(t.max()),
    )
