"""Convert validated observations into evidence. No firewall or network writes."""

import math
import json
import logging
import time
from collections import deque
from ipaddress import IPv4Address, ip_address
from pathlib import Path
from typing import Literal

import pandas as pd
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, model_validator

from core import model
from core.attribution import ipv4, process_name
from core.behaviour import BehaviourTracker
from core.compat import category, first_packet_features, sample_spreads
from core.engine import Engine
from core.live import CAPTURE_POLICY, CaptureTracker, capture_rules
from core.rules import evaluate_rules
from core.schema import DISCRETE_COLS, FEATURES


class SensorIdentity(BaseModel):
    model_config = ConfigDict(extra="forbid")
    address: IPv4Address
    gateway: IPv4Address | None = None
    platform: Literal["Windows", "Linux", "Darwin", "Other"]
    lookup: Literal[
        "off",
        "unsupported",
        "unavailable",
        "unmatched",
        "restricted",
        "matched",
        "other",
        "datagram",
    ]
    app: str | None = Field(default=None, min_length=1, max_length=100)

    @model_validator(mode="after")
    def validate_identity(self):
        if not ipv4(self.address) or (
            self.gateway and (not ipv4(self.gateway) or self.address == self.gateway)
        ):
            raise ValueError("Invalid adapter or gateway")
        if (self.lookup == "matched") != bool(self.app) or (
            self.app
            and (self.platform != "Windows" or process_name(self.app) != self.app)
        ):
            raise ValueError("Expected only a matched Windows executable name")
        return self


class Flow(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    src: IPvAnyAddress
    dst: IPvAnyAddress
    proto: Literal["TCP", "UDP"]
    collector: Literal["scapy", "zeek", "flow"] = "flow"
    identity: SensorIdentity | None = None
    first_flags: int | None = Field(default=None, strict=True, ge=0, le=63)
    capture_gap: bool = Field(default=False, strict=True)
    capture_state: (
        Literal["responded", "refused", "unanswered", "partial", "datagram"] | None
    ) = None
    ts: float = Field(default_factory=time.time, gt=0, lt=4102444800)
    features: dict[str, float] = Field(max_length=34)
    uid: str = Field(min_length=8, max_length=100, pattern=r"^[a-zA-Z0-9_.:-]+$")

    @model_validator(mode="after")
    def schema(self):
        if self.identity:
            local = self.identity.address
            other = local not in (self.src, self.dst) or self.src == self.dst
            if (
                self.collector != "scapy"
                or self.src.version != 4
                or self.dst.version != 4
                or (self.identity.lookup == "other") != other
                or (
                    not other
                    and (self.identity.lookup == "datagram") != (self.proto == "UDP")
                )
            ):
                raise ValueError("Inconsistent live sensor metadata")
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
        s, f = self.capture_state, self.features
        if self.capture_gap and self.collector != "scapy":
            raise ValueError("Capture gaps require a packet collector")
        if self.first_flags is not None:
            if self.collector != "scapy" or self.proto != "TCP":
                raise ValueError("First flags require captured TCP")
            first_packet_features(f, self.first_flags)
        if s is not None:
            if self.collector != "scapy" or (s == "datagram") != (self.proto == "UDP"):
                raise ValueError(
                    "Capture state requires matching packet collector and protocol"
                )
            if s == "unanswered" and (
                f["bwd_pkts"] != 0
                or f["syn_cnt"] < 1
                or f["syn_cnt"] != f["fwd_pkts"]
                or f["ack_cnt"] != 0
                or f["fwd_bytes"] != 0
            ):
                raise ValueError(
                    "Unanswered attempt needs observed SYN-only traffic without replies"
                )
            if s == "refused" and (
                f["bwd_pkts"] < 1 or f["rst_cnt"] < 1 or f["syn_cnt"] < 1
            ):
                raise ValueError("Refused attempt requires SYN and reply evidence")
            if s == "responded" and (
                f["bwd_pkts"] < 1 or f["syn_cnt"] < 2 or f["ack_cnt"] < 1
            ):
                raise ValueError("Responded attempt requires observed SYN and SYN-ACK")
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
    "udp_fanout": "UDP host fan-out",
    "udp_sweep": "UDP port sweep",
    "slow_http": "Repeated slow connections",
    "exfil_spike": "Outbound volume spike",
}


class Detector:
    def __init__(self, bundle=None, watch=None, live=False):
        self.engine = Engine(bundle) if bundle is not None else None
        self.tracker = self.engine.tracker if self.engine else BehaviourTracker()
        self.capture_tracker = CaptureTracker()
        self.live = live
        self.watch = watch or set()
        self.peers = deque(maxlen=4096)
        self.clock = 0.0
        self.shadow_failures = 0
        self.shadow_skipped = 0
        self.shadow_retry = 0.0

    def shadow_health(self):
        return dict(
            enabled=self.engine is not None,
            failures=self.shadow_failures,
            skipped=self.shadow_skipped,
            waiting=self.shadow_retry > 0,
        )

    def score(self, flow):
        f = flow.features
        src, dst = str(flow.src), str(flow.dst)
        ts = flow.ts
        if (
            not self.live and self.clock - ts > 90
        ):  # Starting a new offline time segment
            self.tracker.reset()
            self.capture_tracker.reset()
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
        if self.live or flow.collector == "scapy":
            return self.score_capture(flow, row)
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

    def score_capture(self, flow, row):
        """Capture-backed alerts require packet evidence; CIC model stays in shadow."""
        f, src, dst = flow.features, row["src"], row["dst"]
        if self.live and flow.identity:
            row["identity"] = flow.identity.model_dump(mode="json", exclude_none=True)
        if self.live:
            row["forward_packets"] = int(f["fwd_pkts"])
            row["reverse_packets"] = int(f["bwd_pkts"])
            row["duration_s"] = float(f["duration"])
        state = flow.capture_state or ("datagram" if flow.proto == "UDP" else "partial")
        signals = {}
        flags, reasons, context = self.capture_tracker.assess(
            src,
            dst,
            self.clock,
            f,
            state,
            observed=flow.ts,
            details=signals,
            proto=flow.proto,
            gap=flow.capture_gap,
        )
        if signals:
            row["signals"] = signals
        rule, rule_reasons, rule_context = (
            ("", [], []) if flow.capture_gap else capture_rules(f, flow.proto, state)
        )
        reasons.extend(rule_reasons)
        context.extend(rule_context)
        if flow.capture_gap:
            context.append(
                "The collector lost data in the last 90 seconds. Check coverage before interpreting missing replies."
            )
            row["capture_gap"] = True
        risk = self.capture_tracker.record_outcome(
            src, "known", 0, 0, flags, bool(rule)
        )
        name = NAMES[rule] if rule else NAMES[flags[0]] if flags else ""
        if dst in self.watch:
            name = "Watchlist match"
            reasons.append("Destination appears in the local indicator list.")
        score = round(risk * 100)
        if name:
            score = max(score, 90 if name == "Watchlist match" else 75 if rule else 55)
            if flags and not rule and name != "Watchlist match":
                # Repetition increases evidence of spread, not certainty of malware.
                score = min(score, 69)
        row.update(
            policy=CAPTURE_POLICY,
            capture_state=state,
            model_mode="rules",
            context=context,
        )
        if self.engine is not None and flow.collector != "zeek":
            # Do not let failed optional inference roll back a rule decision.
            if self.live and time.monotonic() < self.shadow_retry:
                self.shadow_skipped += 1
                row["shadow_error"] = True
            else:
                try:
                    extra = self._shadow(flow, name)
                    json.dumps(extra, allow_nan=False)
                except Exception as exc:
                    if not self.live:
                        raise
                    logging.getLogger(__name__).warning(
                        "Shadow scoring paused for 60s (%s)", type(exc).__name__
                    )
                    self.shadow_failures += 1
                    self.shadow_retry = time.monotonic() + 60
                    row["shadow_error"] = True
                else:
                    self.shadow_retry = 0.0
                    row.update(extra)
            if row.get("shadow_error"):
                context.append("Shadow scoring unavailable. Rules were evaluated.")
        return dict(
            **row,
            risk=score,
            title=name or "Observed flow",
            alert=bool(name),
            evidence=reasons,
            flags=flags,
            rule=rule,
        )

    def _shadow(self, flow, name):
        f = flow.features
        row = {}
        b = self.engine.b
        # Compare exactly the same TCP window twice. Only the legacy
        # model input gets first-packet flags. Rules and SHAP use full counts.
        paired = (
            flow.first_flags is not None and b["report"].get("source") == "CIC-IDS-2017"
        )
        candidate = first_packet_features(f, flow.first_flags) if paired else f
        inputs = [f]
        if paired and candidate != f:
            inputs.append(candidate)
        first_idx = len(inputs) - 1
        if paired:
            adjusted = sample_spreads(candidate)
            if adjusted != candidate:
                inputs.append(adjusted)
        X = pd.DataFrame(inputs)[b["features"]]
        scores = model.gate(b, X)
        g = scores[0]
        if paired:
            row["first_packet_assessment"] = category(scores[first_idx])
            row["spread_assessment"] = category(scores[-1])
            row["flag_input_changed"] = candidate != f
        k = int(g["proba"].argmax())
        row.update(
            model=b["report"]["id"],
            model_mode="shadow",
            shadow_status=g["status"],
            p=g["ood_pval"],
            confidence=float(g["proba"][k]),
            top_class=b["class_names"][k],
            prediction_set=g.get("set_classes", []),
            outside_reference=bool(g.get("ood_triggered", False)),
        )
        if name or g["status"] != "known" or k != 0:
            _, contrib = model.explain(b, X.iloc[:1])
            row["shap"] = sorted(
                contrib.items(), key=lambda item: abs(item[1]), reverse=True
            )[:5]
        return row
