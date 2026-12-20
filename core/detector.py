"""Convert validated observations into evidence. No firewall or network writes."""

from pathlib import Path
from collections import deque
from ipaddress import ip_address
from typing import Literal
import time
import math
import pandas as pd
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, model_validator
from core import model
from core.schema import FEATURES, DISCRETE_COLS
from core.engine import Engine
from core.behaviour import BehaviourTracker
from core.rules import evaluate_rules


class Flow(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    src: IPvAnyAddress
    dst: IPvAnyAddress
    proto: Literal["TCP", "UDP"]
    collector: Literal["scapy", "zeek", "flow"] = "flow"
    ts: float = Field(default_factory=time.time, gt=0, lt=4102444800)
    features: dict[str, float] = Field(max_length=34)
    uid: str = Field(min_length=8, max_length=100, pattern=r"^[a-zA-Z0-9_.:-]+$")

    @model_validator(mode="after")
    def schema(self):
        fields = (
            set(FEATURES)
            if self.collector != "zeek"
            else {
                "dst_port",
                "duration",
                "fwd_pkts",
                "bwd_pkts",
                "fwd_bytes",
                "bwd_bytes",
                "pkt_rate",
            }
        )
        if set(self.features) != fields:
            raise ValueError("Unexpected feature schema for collector")
        for k, v in self.features.items():
            if (
                not math.isfinite(v)
                or v < (-1 if k.startswith("init_win") else 0)
                or v > 1e15
            ):
                raise ValueError("Feature out of range")
            if k in DISCRETE_COLS and not v.is_integer():
                raise ValueError("Expected integer counts")
        if self.features["dst_port"] > 65535:
            raise ValueError("Bad port")
        return self


def active_bundle():
    path = Path("models/active")
    if not path.exists():
        return None
    name = path.read_text().strip()
    if not name.isalnum():
        raise RuntimeError("Invalid active model")
    b = model.load(path.parent / name / "bundle.pkl")
    if (
        b["report"]["source"] != "CIC-IDS-2017"
        or b["features"] != FEATURES
        or b["report"]["id"] != name
    ):
        raise RuntimeError("Incompatible model or training provenance")
    return b


def indicators(path=Path("data/indicators.txt")):
    if not path.exists():
        return set()
    return {
        str(ip_address(s.strip()))
        for s in path.read_text().splitlines()
        if s.strip() and not s.lstrip().startswith("#")
    }


NAMES = {
    "syn_flood_sig": "High SYN rate",
    "volumetric_flood_sig": "Traffic burst",
    "low_slow_http_hold": "Prolonged web connection",
    "asymmetric_exfil_burst": "Unusual outbound transfer",
    "beaconing": "Periodic connections",
    "port_sweep": "Port sweep",
    "host_fanout": "Host fan-out",
    "slow_http": "Repeated slow connections",
    "exfil_spike": "Outbound volume spike",
}


class Detector:
    def __init__(self, bundle=None, watch=None):
        self.engine = Engine(bundle) if bundle is not None else None
        self.tracker = self.engine.tracker if self.engine else BehaviourTracker()
        self.watch = watch or set()
        self.peers = deque(maxlen=4096)
        self.clock = 0.0

    def score(self, flow):
        f = flow.features
        src, dst = str(flow.src), str(flow.dst)
        ts = flow.ts
        if self.clock - ts > 90:  # Starting a new offline time segment
            self.tracker.reset()
            self.peers.clear()
            self.clock = ts
        self.clock = max(self.clock, ts)
        ml = self.engine is not None and flow.collector != "zeek"
        port = int(f["dst_port"])
        row = dict(
            ts=ts,
            src=src,
            dst=dst,
            port=port,
            proto=flow.proto,
            bytes=int(f["fwd_bytes"] + f["bwd_bytes"]),
            collector=flow.collector,
            uid=flow.uid,
        )
        if ml:
            r = self.engine.process(f, src, dst, self.clock)
            flags = r["behaviour"]
            rule = r["rule"]
            risk = r["host_risk"]
            name = r["label"] if r["label"] != "BENIGN" else ""
            reasons = [r["reason"]] if name else []
            row.update(
                model=self.engine.b["report"]["id"],
                p=r["ood_pval"],
                confidence=r["confidence"],
                prediction=r["label"],
                recommendation=r["action"],
                costs=r["costs"],
            )
            if name or rule or flags:
                k, contrib = model.explain(self.engine.b, pd.DataFrame([f]))
                row.update(
                    top_class=self.engine.b["class_names"][k],
                    shap=sorted(
                        contrib.items(), key=lambda item: abs(item[1]), reverse=True
                    )[:5],
                )
        else:
            rule, _, reasons = evaluate_rules(f, [])
            flags, _ = self.tracker.update(src, dst, self.clock, f)
            reasons.extend(NAMES[x] for x in flags)
            risk = self.tracker.record_outcome(src, "known", 0, 0, flags, bool(rule))
            name = ""
        if rule:
            name = NAMES[rule]
        elif flags:
            name = NAMES[flags[0]]
        if dst in self.watch:
            name = "Watchlist match"
            reasons.append("Destination appears in the local indicator list.")
        if "beaconing" in flags:
            self.peers.append((self.clock, src, dst, port))
            hosts = {
                s
                for t, s, d, p in self.peers
                if d == dst and p == port and self.clock - t <= 90
            }
            if len(hosts) >= 3:
                name = "Coordinated periodic traffic"
                reasons.append(
                    f"{len(hosts)} hosts show periodic traffic to this same endpoint within 90 seconds."
                )
        score = round(risk * 100)
        if name:
            minimum = (
                90
                if name in ("Coordinated periodic traffic", "Watchlist match")
                else 75
                if rule or "beaconing" in flags
                else 45
            )
            score = max(score, minimum)
        return dict(
            **row,
            risk=score,
            title=name or "Observed flow",
            alert=bool(name),
            evidence=reasons,
            flags=flags,
            rule=rule,
        )
