"""Bounded live capture stages. No packet bodies, IPs or file paths in telemetry."""

import queue
import threading
import time
import uuid
from typing import Annotated, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field

PACKETS = 8192
OBSERVATIONS = 512
HEARTBEAT = 5
STALE = 20
Count = Annotated[int, Field(strict=True, ge=0, le=2**53 - 1)]


SAMPLE_NAME = r"^live-baseline-[0-9]{8}-[0-9]{6}-[0-9]{6}\.jsonl$"


class Health(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session: str = Field(pattern=r"^[0-9a-f]{32}$")
    phase: Literal["running", "draining", "stopped", "failed"]
    seconds: Count
    packets: Count
    packet_queue: Count
    packet_peak: Count
    packet_drops: Count
    flow_queue: Count
    flow_peak: Count
    flow_drops: Count
    unconfirmed: Count
    delivered: Count
    early_flushes: Count
    fragments: Count = 0
    incomplete_frames: Count = 0
    ipv6_seen: Count = 0
    diagnostics: Count | None
    diagnostic_file: str | None = Field(default=None, pattern=SAMPLE_NAME)
    diagnostic_error: bool = Field(strict=True)
    max_lag_ms: Count


class HealthStore:
    """One local sensor per console. Only server receipt time establishes freshness."""

    def __init__(self):
        self.lock = threading.Lock()
        self.latest = None
        self.received = 0.0

    def update(self, report):
        with self.lock:
            self.latest = report
            self.received = time.monotonic()

    def snapshot(self):
        with self.lock:
            if self.latest is None:
                return None
            age = int(time.monotonic() - self.received)
            return dict(
                self.latest.model_dump(exclude={"session"}),
                age=age,
                stale=self.latest.phase in ("running", "draining") and age >= STALE,
            )


class Pipeline:
    """One producer and one consumer per queue. Counters have a single writer.

    Only the flow worker (the main thread) mutates the connection table. The
    sender preserves order. Publishing health never waits on a flow POST.
    """

    def __init__(
        self, send, report, diagnostic_count, packet_cap=PACKETS, flow_cap=OBSERVATIONS
    ):
        self.send, self.report, self.diagnostic_count = send, report, diagnostic_count
        self.packets = queue.Queue(packet_cap)
        self.rows = queue.Queue(flow_cap)
        self.session = uuid.uuid4().hex
        self.start = time.monotonic()
        self.phase = "running"
        self.count = self.packet_peak = self.packet_drops = self.max_lag_ms = 0
        self.flow_peak = self.flow_drops = self.unconfirmed = self.delivered = 0
        self.fragments = self.incomplete_frames = self.ipv6_seen = 0
        self.early_flushes = 0
        self.health_errors = 0
        self.final_health_sent = False
        self.diagnostic_file = None
        self.diagnostic_error = False
        self.error = None
        self.last_gap = float("-inf")
        self.done = threading.Event()
        self.finished = threading.Event()
        self.sender = threading.Thread(target=self._deliver, name="flow-sender")
        self.reporter = threading.Thread(target=self._heartbeat, name="health-reporter")

    def begin(self):
        self.sender.start()
        self.reporter.start()

    def rejected(self, reason):
        if reason == "ipv6":
            self.ipv6_seen += 1
            return
        if reason == "fragment":
            self.fragments += 1
        elif reason == "incomplete":
            self.incomplete_frames += 1
        else:
            raise ValueError("Unknown discard reason")
        self.last_gap = time.monotonic()

    def accept(self, header):
        if header is None:
            return
        self.count += 1
        try:
            self.packets.put_nowait((time.monotonic(), header))
            self.packet_peak = max(self.packet_peak, self.packets.qsize())
        except queue.Full:
            self.packet_drops += 1
            self.last_gap = time.monotonic()

    def take(self, timeout=0.1):
        arrived, header = self.packets.get(timeout=timeout)
        self.max_lag_ms = max(self.max_lag_ms, int(1000 * (time.monotonic() - arrived)))
        return header

    def submit(self, row):
        if time.monotonic() - self.last_gap <= 90:
            row["capture_gap"] = True
        try:
            if self.phase == "draining":
                # The producer is stopping. Give in-flight work room to drain.
                self.rows.put(row)
            else:
                self.rows.put_nowait(row)
            self.flow_peak = max(self.flow_peak, self.rows.qsize())
        except queue.Full:
            self.flow_drops += 1
            self.last_gap = time.monotonic()

    def _deliver(self):
        while not self.done.is_set() or not self.rows.empty():
            try:
                row = self.rows.get(timeout=0.1)
            except queue.Empty:
                continue
            if self.error:
                self.unconfirmed += 1
                continue
            try:
                self.send(row)
                self.delivered += 1
            except Exception as exc:
                # An acknowledgement may have been lost after commit. Stop
                # capture instead of repeatedly timing out on a full queue.
                self.unconfirmed += 1
                self.error = exc

    def snapshot(self):
        return Health(
            session=self.session,
            phase=self.phase,
            seconds=int(time.monotonic() - self.start),
            packets=self.count,
            packet_queue=self.packets.qsize(),
            packet_peak=self.packet_peak,
            packet_drops=self.packet_drops,
            flow_queue=self.rows.qsize(),
            flow_peak=self.flow_peak,
            flow_drops=self.flow_drops,
            unconfirmed=self.unconfirmed,
            delivered=self.delivered,
            early_flushes=self.early_flushes,
            fragments=self.fragments,
            incomplete_frames=self.incomplete_frames,
            ipv6_seen=self.ipv6_seen,
            diagnostics=self.diagnostic_count(),
            diagnostic_file=self.diagnostic_file,
            diagnostic_error=self.diagnostic_error,
            max_lag_ms=self.max_lag_ms,
        )

    def _publish(self, verbose):
        h = self.snapshot()
        if verbose:
            info = (
                "" if h.diagnostics is None else f" | diagnostics {h.diagnostics}/2000"
            )
            print(
                f"{h.phase} | packets {h.packets} | delivered {h.delivered} | "
                f"queue drops {h.packet_drops} packets, {h.flow_drops} flows | "
                f"unconfirmed {h.unconfirmed}{info}",
                flush=True,
            )
        try:
            self.report(h.model_dump())
            if h.phase in ("stopped", "failed"):
                self.final_health_sent = True
        except httpx.HTTPError:
            self.health_errors += 1
            if verbose:
                print(
                    "Collector health update unavailable. Check the local server.",
                    flush=True,
                )

    def _heartbeat(self):
        tick = 0
        while not self.finished.is_set():
            self._publish(tick % 3 == 0)
            tick += 1
            self.finished.wait(HEARTBEAT)
        self._publish(True)

    def finish(self, failed=False):
        self.done.set()
        self.sender.join()
        self.phase = "failed" if self.error or failed else "stopped"
        self.finished.set()
        self.reporter.join()
        if self.error and not failed:
            raise RuntimeError(
                "Flow delivery failed. Check the local server and sensor key."
            ) from self.error
