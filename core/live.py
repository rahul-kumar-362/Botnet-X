"""Conservative evidence policy for packet captures and unvalidated live flows.

The CIC research detector remains available for its feature replay. Live
capture windows do not have the same measurement contract, and model novelty
alone cannot establish a live attack.
"""

import math
from bisect import bisect_right
from statistics import mean, pstdev
from collections import defaultdict, deque
from ipaddress import ip_address

from core.behaviour import DECAY_TAU, BehaviourTracker
from core.rules import evaluate_rules

CAPTURE_POLICY = "capture-v3"
ATTEMPT = {"responded", "refused", "unanswered"}
FAILED = {"refused", "unanswered"}


class CaptureTracker(BehaviourTracker):
    """Separate bounded TCP and UDP evidence per source."""

    def __init__(self, window=90.0):
        super().__init__(window)
        self.udp_hist = defaultdict(lambda: deque(maxlen=1024))

    def reset_host(self, ip):
        super().reset_host(ip)
        self.udp_hist.pop(ip, None)

    def reset(self):
        super().reset()
        self.udp_hist.clear()

    def assess(
        self,
        src,
        dst,
        ts,
        flow,
        state,
        *,
        observed=None,
        details=None,
        proto="TCP",
        gap=False,
    ):
        if src not in self.hist and len(self.hist) >= 4096:
            self.reset_host(min(self.last_ts, key=self.last_ts.get))
        tcp = self.hist[src]
        udp = self.udp_hist[src] if proto == "UDP" else self.udp_hist.get(src)
        h = udp if proto == "UDP" else tcp
        port = int(flow["dst_port"])
        # Expiry and batching can deliver an older observation after a reply.
        # Order attempts by capture time, without reversing the decay clock.
        observed = ts if observed is None else observed
        details = {} if details is None else details
        while h and ts - h[0][0] > self.window:
            h.popleft()
        if gap:
            # Previous missing replies may reflect collection loss. Rebuild the host history.
            tcp.clear()
            if udp is not None:
                udp.clear()
        eligible = state in ATTEMPT and proto == "TCP"
        if proto == "UDP" and state == "datagram" and flow.get("fwd_pkts", 0) > 0:
            addr = ip_address(dst)
            if addr.version == 4 and not (
                addr.is_multicast
                or addr.is_loopback
                or addr.is_unspecified
                or addr.is_link_local
                or int(addr) == 0xFFFFFFFF
                or not port
            ):
                state = "udp_reply" if flow.get("bwd_pkts", 0) > 0 else "udp_oneway"
                eligible = True
        if eligible and not gap and ts - observed <= self.window:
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
        attempts = (
            {(d, p): s for _, d, p, s, _ in h}
            if proto == "TCP" and state in FAILED and not gap
            else {}
        )
        if (
            not gap
            and proto == "TCP"
            and state in FAILED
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
        if not gap and state == "udp_oneway" and ts - observed <= self.window:
            udp = {(d, p): s for _, d, p, s, _ in h if s in ("udp_oneway", "udp_reply")}
            if udp.get((dst, port)) == "udp_oneway":
                for subset, threshold, key, description in (
                    (
                        {d: s for (d, p), s in udp.items() if p == port},
                        20,
                        "udp_fanout",
                        "distinct hosts on one UDP port",
                    ),
                    (
                        {p: s for (d, p), s in udp.items() if d == dst},
                        24,
                        "udp_sweep",
                        "distinct UDP ports on one host",
                    ),
                ):
                    one = sum(s == "udp_oneway" for s in subset.values())
                    if one >= threshold and one * 5 >= 4 * len(subset):
                        flags.append(key)
                        details[key] = dict(
                            unique=len(subset), one_way=one, reverse=len(subset) - one
                        )
                        reasons.append(
                            f"{one}/{len(subset)} {description} had no observed reverse packets within 90 seconds."
                        )
                        context.append(
                            "UDP has no handshake. This is unusual connection spread, not proof of malware. Inspect the local application, service and capture coverage."
                        )
        # Successful periodic connections may be scheduled software or C2.
        # Retain the observation without converting it into an incident.
        periodic = (
            [
                (t, size)
                for t, d, p, s, size in h
                if d == dst and p == port and s == "responded" and size > 0
            ]
            if not gap and proto == "TCP" and state == "responded"
            else []
        )
        if (
            not gap
            and proto == "TCP"
            and state == "responded"
            and len(periodic) >= 4
            and periodic[-1][0] == observed
        ):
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
