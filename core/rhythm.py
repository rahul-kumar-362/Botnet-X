"""Bounded, passive timing evidence. Never modifies risk, alerts or response."""

from bisect import insort
from collections import OrderedDict
from statistics import median

WINDOW = 1800
SAMPLES = 8
LIMIT = 4096


def pattern(points):
    """Check consecutive connection starts, never individual packet timing."""
    if len(points) != SAMPLES:
        return None
    times, sizes = zip(*points)
    span = times[-1] - times[0]
    if not 180 <= span <= WINDOW:
        return None
    gaps = [b - a for a, b in zip(times, times[1:])]
    period = median(gaps)
    if not 15 <= period <= 240 or min(gaps) < period / 2 or max(gaps) > 2.2 * period:
        return None
    regular = sum(abs(g - period) <= 0.20 * period for g in gaps)
    typical = median(sizes)
    similar = sum(abs(s - typical) <= 0.40 * typical for s in sizes)
    # A second, stricter screen for five consecutive-period gaps plus two
    # double-period gaps. Both are timing observations, never proof of a callback.
    doubles = sum(abs(g - 2 * period) <= 0.20 * period for g in gaps)
    spaced = (
        regular == 5
        and doubles == 2
        and similar >= 7
        and all(
            min(abs(g - period), abs(g - 2 * period)) <= 0.10 * period for g in gaps
        )
    )
    if (regular < 6 or similar < 6) and not spaced:
        return None
    return dict(
        samples=SAMPLES,
        interval=round(period, 1),
        span=round(span, 1),
        regular=regular,
        double_gaps=doubles,
        spaced=spaced,
        similar=similar,
        typical_bytes=round(typical),
        gaps=[round(g, 1) for g in gaps],
    )


class RhythmTracker:
    """Caller serializes updates. Capture time may arrive out of order."""

    def __init__(self, limit=LIMIT):
        self.limit = limit
        self.groups = OrderedDict()
        self.matches = {}
        self.clock = 0
        self.evictions = 0
        self.eligible = 0
        self.gap = False
        self.retries = OrderedDict()
        self.episodes = {}
        self.failed = 0

    def clear(self):
        self.groups.clear()
        self.matches.clear()
        self.retries.clear()
        self.episodes.clear()

    def observe(self, key, start, size):
        self.clock = max(start, self.clock)
        cutoff = self.clock - WINDOW
        if start < cutoff or size <= 0:
            return None
        self.eligible += 1
        if key not in self.groups and len(self.groups) >= self.limit:
            oldest, _ = self.groups.popitem(last=False)
            self.matches.pop(oldest, None)
            self.evictions += 1
        points = self.groups.setdefault(key, [])
        self.groups.move_to_end(key)
        points[:] = [p for p in points if p[0] >= cutoff]
        if any(t == start for t, _ in points) or (
            len(points) == SAMPLES and start < points[0][0]
        ):
            return None
        insort(points, (start, size))
        del points[:-SAMPLES]
        evidence = pattern(points)
        if evidence:
            self.matches[key] = dict(evidence, last=points[-1][0], first=points[0][0])
        else:
            self.matches.pop(key, None)
        return evidence

    def attempt(self, key, start, state, sent=0, received=0):
        """Count repeated attempts to one peer separately from periodic data exchanges."""
        self.clock = max(self.clock, start)
        if start < self.clock - 600 or state not in (
            "unanswered",
            "refused",
            "responded",
        ):
            return None
        if key not in self.retries and len(self.retries) >= self.limit:
            oldest, _ = self.retries.popitem(last=False)
            self.episodes.pop(oldest, None)
            self.evictions += 1
        history = self.retries.setdefault(key, [])
        self.retries.move_to_end(key)
        history[:] = [(t, s) for t, s in history if t >= self.clock - 600]
        if any(t == start for t, _ in history):
            return None
        insort(history, (start, state))
        del history[:-64]
        if state == "responded":
            prior = self.episodes.get(key)
            if prior and start > prior["last"]:
                prior["later_reply"] = True
                prior["reply_at"] = min(start, prior.get("reply_at", start))
                if min(sent, received) > 0:
                    prior["data_at"] = min(start, prior.get("data_at", start))
            elif prior and prior["first"] <= start <= prior["last"]:
                # A late reply inside a recorded run invalidates that evidence.
                self.episodes.pop(key)
            if min(sent, received) > 0:
                return self.observe(key, start, sent + received)
            return None
        self.failed += 1
        # A captured reply ends a run. A late earlier failure must not reopen it.
        last_reply = max((t for t, s in history if s == "responded"), default=-1)
        run = [(t, s) for t, s in history if t > last_reply]
        if start <= last_reply or len(run) < 6:
            return None
        gaps = [b[0] - a[0] for a, b in zip(run, run[1:])]
        bursts = 1 + sum(g >= 20 for g in gaps)
        span = run[-1][0] - run[0][0]
        if bursts < 3 or span < 60:
            return None
        starts = [run[0][0]] + [
            run[i + 1][0] for i, gap in enumerate(gaps) if gap >= 20
        ]
        intervals = [b - a for a, b in zip(starts, starts[1:])]
        period = median(intervals)
        regular_bursts = len(intervals) >= 4 and all(
            abs(g - period) <= 0.15 * period for g in intervals
        )
        evidence = dict(
            regular_bursts=regular_bursts,
            burst_interval=round(period, 1),
            first=run[0][0],
            last=run[-1][0],
            samples=len(run),
            unanswered=sum(s == "unanswered" for _, s in run),
            bursts=bursts,
            span=round(span, 1),
            later_reply=False,
        )
        self.episodes[key] = evidence
        return evidence

    def capture(self, flow):
        if flow.capture_gap:
            self.clear()
            self.gap = True
            return None
        f, sensor = flow.features, flow.identity
        if (
            not sensor
            or sensor.address != flow.src
            or flow.dst in (flow.src, sensor.gateway)
            or flow.collector != "scapy"
            or flow.proto != "TCP"
            or not f["dst_port"]
            or f["duration"] > 60
            or flow.dst.is_multicast
            or flow.dst.is_unspecified
        ):
            return None
        key = (str(flow.src), str(flow.dst), int(f["dst_port"]), sensor.app)
        return self.attempt(
            key,
            flow.ts - f["duration"],
            flow.capture_state,
            int(f["fwd_bytes"]),
            int(f["bwd_bytes"]),
        )

    def snapshot(self, now):
        rows = [
            dict(src=s, dst=d, port=p, app=a, kind=kind, **e)
            for kind, matches in (("periodic", self.matches), ("retry", self.episodes))
            for (s, d, p, a), e in matches.items()
            if e["first"] >= now - WINDOW
        ]
        rows.sort(key=lambda r: r["last"], reverse=True)
        return dict(
            eligible=self.eligible,
            failed=self.failed,
            evictions=self.evictions,
            gap=self.gap,
            count=len(rows),
            regular_retries=sum(bool(r.get("regular_bursts")) for r in rows),
            later_data=sum("data_at" in r for r in rows),
            spaced=sum(bool(r.get("spaced")) for r in rows),
            periodic=sum(r["kind"] == "periodic" for r in rows),
            rows=rows[:25],
        )
