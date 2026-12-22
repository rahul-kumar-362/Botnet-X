"""Compare CIC-IDS-2017's legacy first-packet flag semantics with full counts."""

FLAGS = ("fin_cnt", "syn_cnt", "rst_cnt", "psh_cnt", "ack_cnt", "urg_cnt")


def first_packet_features(features, mask):
    """Create an independent research input, never alter live evidence."""
    if type(mask) is not int or not 0 <= mask <= 63:
        raise ValueError("Expected a six-bit first packet flag mask")
    result = features.copy()
    for bit, name in enumerate(FLAGS):
        value = (mask >> bit) & 1
        if value > features[name]:
            raise ValueError("First packet flag missing from totals")
        result[name] = float(value)
    return result


def category(gate):
    if gate["status"] == "ambiguous":
        return "ambiguous"
    if gate["status"] != "known" or not gate.get("set_classes"):
        return "unfamiliar"
    return "benign" if gate["set_classes"] == ["BENIGN"] else "class"


def sample_spreads(features):
    """Isolate sample SD vs population SD. Each interarrival series has n-1 gaps."""
    result = features.copy()
    fwd, back = features["fwd_pkts"], features["bwd_pkts"]
    for key, n in (
        ("fwd_pkt_std", fwd),
        ("bwd_pkt_std", back),
        ("iat_std", fwd + back - 1),
        ("fwd_iat_std", fwd - 1),
        ("bwd_iat_std", back - 1),
    ):
        if n > 1:
            result[key] *= (n / (n - 1)) ** 0.5
    return result


def cause(gate):
    if category(gate) != "unfamiliar":
        return None
    outside = bool(gate.get("ood_triggered"))
    empty = not gate.get("set_classes")
    if outside and empty:
        return "both"
    if outside:
        return "outside"
    return "empty" if empty else "unspecified"
