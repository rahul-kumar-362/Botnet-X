"""
Layer 1: Fast-path deterministic signature & heuristic rules.
Provides transparent SOC-style signature matching while preserving open-set safety.
"""


def evaluate_rules(
    flow: dict, class_names: list[str]
) -> tuple[str, int | None, list[str]]:
    """
    Returns (rule_name, override_cls_idx_or_None, reasons).
    Only overrides classification when the signature unambiguously matches a known class in class_names.
    """
    reasons = []
    rule = ""
    override_cls = None

    syn = float(flow.get("syn_cnt", 0))
    bwd = float(flow.get("bwd_pkts", 0))
    fwd = float(flow.get("fwd_pkts", 0))
    dur = float(flow.get("duration", 0))
    pr = float(flow.get("pkt_rate", 0))
    fbytes = float(flow.get("fwd_bytes", 0))
    bbytes = float(flow.get("bwd_bytes", 0))
    dport = int(flow.get("dst_port", 0))

    if syn >= 40 and bwd <= 2 and pr > 200:
        rule = "syn_flood_sig"
        reasons.append(
            "L1 Rule [syn_flood_sig]: high SYN rate with minimal backward response"
        )
        for cand in ("DDoS", "DoS Hulk", "dos_flood"):
            if cand in class_names:
                override_cls = class_names.index(cand)
                break
    elif pr > 8000 and fbytes > 40000 and bwd <= 2:
        rule = "volumetric_flood_sig"
        reasons.append(
            "L1 Rule [volumetric_flood_sig]: extreme packet-rate unidirectional burst"
        )
        for cand in ("DDoS", "DoS Hulk", "dos_flood"):
            if cand in class_names:
                override_cls = class_names.index(cand)
                break
    elif (
        dur > 15.0
        and pr < 3.0
        and dport in (80, 443, 8080)
        and bbytes < 250
        and fwd >= 3
    ):
        rule = "low_slow_http_hold"
        reasons.append(
            "L1 Rule [low_slow_http_hold]: protracted low-rate HTTP socket hold"
        )
    elif fbytes > 200000 and fbytes / (bbytes + 1.0) > 8.0:
        rule = "asymmetric_exfil_burst"
        reasons.append(
            "L1 Rule [asymmetric_exfil_burst]: heavy outbound byte asymmetry"
        )

    return rule, override_cls, reasons
