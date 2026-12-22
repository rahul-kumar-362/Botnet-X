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
