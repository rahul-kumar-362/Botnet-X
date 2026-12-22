"""Conservative evidence policy for packet captures and unvalidated live flows.

The CIC research detector remains available for its feature replay. Live
capture windows do not have the same measurement contract, and model novelty
alone cannot establish a live attack.
"""

import math
from bisect import bisect_right
from statistics import mean, pstdev

from core.behaviour import DECAY_TAU, BehaviourTracker
from core.rules import evaluate_rules

CAPTURE_POLICY = "capture-v2"
ATTEMPT = {"responded", "refused", "unanswered"}
FAILED = {"refused", "unanswered"}


class CaptureTracker(BehaviourTracker):
    """Track observed TCP connection attempts, rather than all IP pairs."""

    def assess(self, src, dst, ts, flow, state, *, observed=None, details=None):
        if src not in self.hist and len(self.hist) >= 4096:
            self.reset_host(min(self.last_ts, key=self.last_ts.get))
        h = self.hist[src]
        port = int(flow["dst_port"])
        # Expiry and batching can deliver an older observation after a reply.
        # Order attempts by capture time, without reversing the decay clock.
        observed = ts if observed is None else observed
        details = {} if details is None else details
        while h and ts - h[0][0] > self.window:
            h.popleft()
        if state in ATTEMPT and ts - observed <= self.window:
            entry = (
                observed,
                dst,
                port,
                state,
                flow.get("fwd_bytes", 0) + flow.get("bwd_bytes", 0),
            )
            if not h or h[-1][0] <= observed:
                h.append(entry)
            elif len(h) < h.maxlen or observed >= h[0][0]:
                if len(h) == h.maxlen:
                    h.popleft()
                h.insert(bisect_right(h, observed, key=lambda row: row[0]), entry)
        dt = max(0, ts - self.last_ts.get(src, ts))
        self.risk[src] *= math.exp(-dt / DECAY_TAU)
        self.last_ts[src] = ts

        flags, reasons, context = [], [], []
        # New connection attempts only; a later response supersedes a failure
        # to the same peer/service for the distinct-endpoint ratio.
        attempts = {(d, p): s for _, d, p, s, _ in h}
        if (
            state in FAILED
            and ts - observed <= self.window
            and attempts.get((dst, port)) in FAILED
        ):
            ports = {p: s for (d, p), s in attempts.items() if d == dst}
            hosts = {d: s for (d, p), s in attempts.items() if p == port}
            for group, threshold, flag, description in (
                (ports, 12, "port_sweep", "distinct ports on one destination"),
                (hosts, 10, "host_fanout", "distinct destinations on one port"),
            ):
                failed = sum(s in FAILED for s in group.values())
                if failed >= threshold and failed >= 0.8 * len(group):
                    flags.append(flag)
                    unanswered = sum(s == "unanswered" for s in group.values())
                    details[flag] = dict(
                        unique=len(group),
                        unanswered=unanswered,
                        refused=failed - unanswered,
                        responded=len(group) - failed,
                    )
                    context.append(
                        f"Latest result per target across {description}: "
                        f"{unanswered} without a visible reply, {failed - unanswered} reset, "
                        f"{len(group) - failed} responded. Repeated attempts count once per target."
                    )
                    reasons.append(
                        f"Observed {failed}/{len(group)} unsuccessful TCP "
                        f"attempts across {description} within 90 seconds. "
                        "Capture loss can also resemble failed connections."
                    )
        # Successful periodic connections may be scheduled software or C2.
        # Retain the observation without converting it into an incident.
        periodic = [
            (t, size)
            for t, d, p, s, size in h
            if d == dst and p == port and s == "responded" and size > 0
        ]
        if state == "responded" and len(periodic) >= 4 and periodic[-1][0] == observed:
            gaps = [b[0] - a[0] for a, b in zip(periodic, periodic[1:])]
            sizes = [v for _, v in periodic]
            if mean(gaps) >= 1 and pstdev(gaps) / mean(gaps) < 0.35:
                if pstdev(sizes) / mean(sizes) < 0.85:
                    details["periodic"] = dict(
                        samples=len(periodic), interval=round(mean(gaps), 2)
                    )
                    context.append(
                        f"{len(periodic)} TCP exchanges with replies and data, "
                        f"averaging {mean(gaps):.1f} seconds apart. "
                        "Check scheduled apps and updates before escalating."
                    )
        return flags, reasons, context


def capture_rules(flow, proto, state):
    """Only strong packet evidence raises a rule; weaker cues stay visible."""
    syn, ack = flow.get("syn_cnt", 0), flow.get("ack_cnt", 0)
    if (
        proto == "TCP"
        and state != "responded"
        and syn >= 40
        and flow.get("bwd_pkts", 0) <= 2
        and ack <= 2
        and flow.get("fwd_pkts", 0) >= syn
        and flow.get("duration", 0) >= 1
        and flow.get("pkt_rate", 0) > 200
    ):
        return (
            "syn_flood_sig",
            [
                "Sustained high SYN count with few observed replies. Verify capture coverage."
            ],
            [],
        )
    rule, _, reasons = evaluate_rules(flow, [])
    return "", [], reasons if rule and rule != "syn_flood_sig" else []
