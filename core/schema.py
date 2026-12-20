"""
Canonical feature schema, CIC-IDS-2017 mappings, threat severities, and host profiles.
Names match across sources. Packet accounting and timeout semantics differ by collector.
"""

FEATURES = [
    "dst_port",
    "duration",
    "fwd_pkts",
    "bwd_pkts",
    "fwd_bytes",
    "bwd_bytes",
    "fwd_pkt_max",
    "fwd_pkt_min",
    "fwd_pkt_mean",
    "fwd_pkt_std",
    "bwd_pkt_max",
    "bwd_pkt_min",
    "bwd_pkt_mean",
    "bwd_pkt_std",
    "pkt_rate",
    "byte_rate",
    "iat_mean",
    "iat_std",
    "iat_max",
    "iat_min",
    "fwd_iat_mean",
    "fwd_iat_std",
    "bwd_iat_mean",
    "bwd_iat_std",
    "fin_cnt",
    "syn_cnt",
    "rst_cnt",
    "psh_cnt",
    "ack_cnt",
    "urg_cnt",
    "avg_pkt_size",
    "bytes_ratio",
    "init_win_fwd",
    "init_win_bwd",
]

# Integer / discrete-like columns kept integral during hybrid SMOTE augmentation
DISCRETE_COLS = {
    "dst_port",
    "fwd_pkts",
    "bwd_pkts",
    "fin_cnt",
    "syn_cnt",
    "rst_cnt",
    "psh_cnt",
    "ack_cnt",
    "urg_cnt",
    "init_win_fwd",
    "init_win_bwd",
}

CIC_COLUMN_MAP = {
    "dst_port": "Destination Port",
    "duration": "Flow Duration",
    "fwd_pkts": "Total Fwd Packets",
    "bwd_pkts": "Total Backward Packets",
    "fwd_bytes": "Total Length of Fwd Packets",
    "bwd_bytes": "Total Length of Bwd Packets",
    "fwd_pkt_max": "Fwd Packet Length Max",
    "fwd_pkt_min": "Fwd Packet Length Min",
    "fwd_pkt_mean": "Fwd Packet Length Mean",
    "fwd_pkt_std": "Fwd Packet Length Std",
    "bwd_pkt_max": "Bwd Packet Length Max",
    "bwd_pkt_min": "Bwd Packet Length Min",
    "bwd_pkt_mean": "Bwd Packet Length Mean",
    "bwd_pkt_std": "Bwd Packet Length Std",
    "pkt_rate": "Flow Packets/s",
    "byte_rate": "Flow Bytes/s",
    "iat_mean": "Flow IAT Mean",
    "iat_std": "Flow IAT Std",
    "iat_max": "Flow IAT Max",
    "iat_min": "Flow IAT Min",
    "fwd_iat_mean": "Fwd IAT Mean",
    "fwd_iat_std": "Fwd IAT Std",
    "bwd_iat_mean": "Bwd IAT Mean",
    "bwd_iat_std": "Bwd IAT Std",
    "fin_cnt": "FIN Flag Count",
    "syn_cnt": "SYN Flag Count",
    "rst_cnt": "RST Flag Count",
    "psh_cnt": "PSH Flag Count",
    "ack_cnt": "ACK Flag Count",
    "urg_cnt": "URG Flag Count",
    "avg_pkt_size": "Average Packet Size",
    "init_win_fwd": "Init_Win_bytes_forward",
    "init_win_bwd": "Init_Win_bytes_backward",
}

# CIC-IDS-2017 stores duration & IATs in microseconds; normalize to seconds
CIC_TIME_COLS = [
    "duration",
    "iat_mean",
    "iat_std",
    "iat_max",
    "iat_min",
    "fwd_iat_mean",
    "fwd_iat_std",
    "bwd_iat_mean",
    "bwd_iat_std",
]

# Primary open-set split on real CIC-IDS-2017:
# Known families are trained; UNSEEN_FAMILIES are strictly held out as true zero-day threats.
KNOWN_CLASSES = [
    "BENIGN",
    "Bot",
    "DDoS",
    "DoS GoldenEye",
    "DoS Hulk",
    "FTP-Patator",
    "PortScan",
    "SSH-Patator",
]

UNSEEN_FAMILIES = [
    "Web Attack - Brute Force",
    "Web Attack - XSS",
    "Web Attack - Sql Injection",
    "DoS slowloris",
    "DoS Slowhttptest",
    "Infiltration",
    "Heartbleed",
]

# Threat severity multipliers used in the cost-aware response loss matrix
SEVERITY = {
    "BENIGN": 0.0,
    "Bot": 1.4,
    "DDoS": 1.25,
    "DoS Hulk": 1.15,
    "DoS GoldenEye": 1.15,
    "DoS slowloris": 1.2,
    "DoS Slowhttptest": 1.2,
    "PortScan": 0.65,
    "FTP-Patator": 1.0,
    "SSH-Patator": 1.05,
    "Web Attack - Brute Force": 1.15,
    "Web Attack - XSS": 1.2,
    "Web Attack - Sql Injection": 1.45,
    "Infiltration": 1.5,
    "Heartbleed": 1.5,
    # Fallback / custom names
    "dos_flood": 1.15,
    "port_scan": 0.65,
    "botnet_irc": 1.35,
    "botnet_http": 1.4,
    "botnet_p2p": 1.4,
}

# Enterprise host asset inventory (criticality multiplies false-block disruption cost)
HOST_PROFILES = {
    "10.0.0.2": {"name": "Core-DB-01", "role": "server", "criticality": 3.5},
    "10.0.0.3": {"name": "Auth-AD-01", "role": "server", "criticality": 3.5},
    "10.0.0.4": {"name": "Web-App-01", "role": "server", "criticality": 2.2},
    "10.0.0.5": {"name": "File-NAS-01", "role": "server", "criticality": 2.0},
}
for _i in range(10, 25):
    HOST_PROFILES[f"10.0.0.{_i}"] = {
        "name": f"WS-{_i:02d}",
        "role": "workstation",
        "criticality": 1.0,
    }
for _i in range(25, 30):
    HOST_PROFILES[f"10.0.0.{_i}"] = {
        "name": f"IoT-{_i:02d}",
        "role": "iot",
        "criticality": 0.6,
    }


def get_host_criticality(ip: str, overrides: dict | None = None) -> float:
    if overrides and ip in overrides:
        return float(overrides[ip])
    if ip in HOST_PROFILES:
        return float(HOST_PROFILES[ip]["criticality"])
    return 1.0


def get_host_meta(ip: str) -> dict:
    if ip in HOST_PROFILES:
        return HOST_PROFILES[ip]
    if ip.startswith("10.0.0."):
        return {"name": ip, "role": "workstation", "criticality": 1.0}
    return {"name": ip, "role": "external", "criticality": 0.8}
