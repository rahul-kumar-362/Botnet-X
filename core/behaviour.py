"""
Layer 4: Per-host sliding-window behavioural tracker + EWMA Host Risk Accumulator.

Detects temporal multi-flow botnet kill-chain indicators that single-flow ML cannot see:
  * beaconing     : >=4 flows to the same (dst, dport) with periodic IAT & steady payload size
  * port_sweep    : >=12 distinct (dst, dport) endpoints probed inside window
  * host_fanout   : >=10 distinct destination hosts contacted inside window
  * slow_http     : >=4 long-duration low-rate flows targeting the same host
  * exfil_spike   : cumulative outbound bytes > 150 KB with >4x fwd/bwd asymmetry
"""

from collections import defaultdict, deque
import math
import numpy as np

WINDOW = 90.0  # seconds
DECAY_TAU = 120.0  # seconds for EWMA risk decay


class BehaviourTracker:
    def __init__(self, window: float = WINDOW):
        self.window = window
        self.hist = defaultdict(
            lambda: deque(maxlen=1024)
        )  # src -> deque[(ts, dst, dport, fbytes, bbytes, dur, prate)]
        self.risk = defaultdict(float)  # src -> EWMA risk in [0, 1]
        self.last_ts = {}  # src -> last seen timestamp

    def update(
        self, src: str, dst: str, ts: float, flow: dict | None = None
    ) -> tuple[list[str], float]:
        flow = flow or {}
        dport = int(flow.get("dst_port", 0))
        fbytes = float(flow.get("fwd_bytes", 0.0))
        bbytes = float(flow.get("bwd_bytes", 0.0))
        dur = float(flow.get("duration", 0.0))
        prate = float(flow.get("pkt_rate", 0.0))

        if src not in self.hist and len(self.hist) >= 4096:
            self.reset_host(min(self.last_ts, key=self.last_ts.get))
        h = self.hist[src]
        h.append((ts, dst, dport, fbytes, bbytes, dur, prate))
        while h and ts - h[0][0] > self.window:
            h.popleft()

        # Exponential decay of prior risk based on elapsed time
        prev_t = self.last_ts.get(src, ts)
        dt = max(0.0, ts - prev_t)
        self.risk[src] *= math.exp(-dt / DECAY_TAU)
        self.last_ts[src] = ts

        flags = []
        # 1. Periodic C2 beaconing to same (dst, dport)
        same_ep = [
            (t, fb + bb) for t, d, dp, fb, bb, _, _ in h if d == dst and dp == dport
        ]
        if len(same_ep) >= 4:
            times = np.array([x[0] for x in same_ep])
            sizes = np.array([x[1] for x in same_ep])
            gaps = np.diff(times)
            gap_cv = gaps.std() / (gaps.mean() + 1e-6) if gaps.mean() > 0 else 99.0
            sz_cv = sizes.std() / (sizes.mean() + 1e-6) if sizes.mean() > 0 else 0.0
            if gap_cv < 0.35 and sz_cv < 0.85:
                flags.append("beaconing")

        # 2. Port sweep across (dst, dport)
        if len({(d, dp) for _, d, dp, _, _, _, _ in h}) >= 12:
            flags.append("port_sweep")

        # 3. Horizontal fan-out (P2P botnet / worm propagation)
        if len({d for _, d, _, _, _, _, _ in h}) >= 10:
            flags.append("host_fanout")

        # 4. Low-and-slow HTTP connection holding
        slow_cnt = sum(
            1 for _, d, _, _, _, dr, pr in h if d == dst and dr > 4.0 and pr < 10.0
        )
        if slow_cnt >= 4:
            flags.append("slow_http")

        # 5. Sustained outbound exfiltration asymmetry
        tot_fb = sum(x[3] for x in h)
        tot_bb = sum(x[4] for x in h)
        if len(h) >= 3 and tot_fb > 150_000 and (tot_fb / (tot_bb + 1.0)) > 4.0:
            flags.append("exfil_spike")

        return flags, float(self.risk[src])

    def record_outcome(
        self,
        src: str,
        status: str,
        cls_idx: int,
        anom_score: float,
        flags: list[str],
        has_rule: bool,
    ) -> float:
        """Update persistent EWMA host risk after the hybrid decision."""
        signal = 0.0
        if status == "known" and cls_idx > 0:
            signal = max(signal, 0.85)
        elif status == "unknown_attack":
            signal = max(signal, 0.78)
        elif status == "unknown_suspect":
            signal = max(signal, 0.42)
        elif status == "ambiguous":
            signal = max(signal, 0.50)

        if flags:
            signal = max(signal, min(0.95, 0.55 + 0.15 * len(flags)))
        if has_rule:
            signal = max(signal, 0.85)
        signal = max(signal, 0.35 * float(anom_score))

        alpha_ewma = 0.35 if signal > self.risk[src] else 0.12
        self.risk[src] = float(
            np.clip((1.0 - alpha_ewma) * self.risk[src] + alpha_ewma * signal, 0.0, 1.0)
        )
        return self.risk[src]

    def reset_host(self, ip: str):
        self.hist.pop(ip, None)
        self.risk.pop(ip, None)
        self.last_ts.pop(ip, None)

    def get_all_risks(self) -> dict[str, float]:
        return {ip: round(float(r), 4) for ip, r in self.risk.items()}

    def reset(self):
        self.hist.clear()
        self.risk.clear()
        self.last_ts.clear()
