"""
Live packet capture & offline PCAP replay aligned with BotShield's 34-feature schema.
Needs Scapy and permission to capture on the selected interface.

Usage:
  Live interface : python capture.py --iface eth0
  Windows apps   : python capture.py --iface "Wi-Fi" --apps
  Offline PCAP   : python capture.py --pcap traffic.pcap
"""

import math
import argparse
import json
import os
import queue
import re
import signal
import threading
import time
import uuid
from collections import OrderedDict
from pathlib import Path
from socket import inet_ntoa
from typing import NamedTuple

import dpkt
import httpx
import numpy as np

from core.attribution import InterfaceContext, interface_info
from core.pipeline import SAMPLE_NAME, Pipeline
from core.session08 import save_report

API = "http://127.0.0.1:8765/api/flows/"
diagnostic_writer = None
diagnostic_count = 0
DIAGNOSTIC_LIMIT = 2000
interface_context = None
pipeline = None
# Shared budget across all active flows, as well as per-flow limits.
MAX_BUFFERED_PACKETS = 131072
buffered = 0


def _empty_flow():
    return dict(
        src=None,
        dst=None,
        sport=0,
        dport=0,
        t=[],
        ft=[],
        bt=[],
        f_lens=[],
        b_lens=[],
        fin=0,
        syn=0,
        rst=0,
        psh=0,
        ack=0,
        urg=0,
        win_fwd=-1,
        win_bwd=-1,
        initial_syn=False,
        reverse_syn_ack=False,
        reverse_rst=False,
    )


flows = OrderedDict()


class Header(NamedTuple):
    ts: float
    src: str
    dst: str
    sport: int
    dport: int
    tcp: bool
    flags: int
    window: int
    length: int


def decode(ts, raw, rejected=None):
    # No payload bytes or Scapy objects are retained in the queue.
    def skip(reason):
        if rejected is not None:
            rejected(reason)
        return None

    try:
        stamp = float(ts)
        if not math.isfinite(stamp) or stamp < 0:
            return skip("incomplete")
        frame = dpkt.ethernet.Ethernet(raw)
        ip = frame.data
        if isinstance(ip, dpkt.ip6.IP6):
            return skip("ipv6")
        if not isinstance(ip, dpkt.ip.IP):
            if frame.type == dpkt.ethernet.ETH_TYPE_IP:
                return skip("incomplete")
            return None
        if ip.p not in (6, 17):
            return None
        if ip.offset or ip.mf:
            return skip("fragment")
        # Validate declared lengths before using packet counts, flags or payload sizes.
        # dpkt can decode a partial TCP header even when the frame is truncated.
        if ip.v != 4 or ip.hl < 5 or ip.len != len(ip):
            return skip("incomplete")
        seg = ip.data
        tcp = ip.p == 6
        if tcp:
            if (
                not isinstance(seg, dpkt.tcp.TCP)
                or seg.off < 5
                or seg.off * 4 > len(seg)
            ):
                return skip("incomplete")
        elif not isinstance(seg, dpkt.udp.UDP) or seg.ulen < 8 or seg.ulen != len(seg):
            return skip("incomplete")
        return Header(
            stamp,
            inet_ntoa(ip.src),
            inet_ntoa(ip.dst),
            seg.sport,
            seg.dport,
            tcp,
            int(seg.flags) if tcp else 0,
            int(seg.win) if tcp else -1,
            len(seg.data),
        )
    except (
        dpkt.UnpackError,
        ValueError,
        IndexError,
        TypeError,
        OverflowError,
        OSError,
    ):
        return skip("incomplete")


def on_packet(ts, raw):
    header = decode(ts, raw)
    if header is not None:
        process(header)


def close_flow(key, end):
    global buffered
    f = flows.pop(key)
    buffered -= len(f["t"])
    emit(f, end)


def process(header):
    global buffered
    ts, src, dst, sport, dport, tcp, flags, window, plen = header
    if not flows:
        buffered = 0
    syn_start = (
        tcp
        and bool(flags & dpkt.tcp.TH_SYN)
        and not bool(flags & (dpkt.tcp.TH_ACK | dpkt.tcp.TH_RST | dpkt.tcp.TH_FIN))
    )
    k = (tuple(sorted([(src, sport), (dst, dport)])), "TCP" if tcp else "UDP")
    if k in flows:
        old = flows[k]
        if ts - old["t"][-1] > 5:
            close_flow(k, "idle")
        elif (
            ts - old["t"][0] >= 60
            or len(old["t"]) >= 4096
            or (
                syn_start
                and (
                    not old["initial_syn"]
                    or old["reverse_syn_ack"]
                    or old["reverse_rst"]
                )
            )
        ):
            close_flow(k, "partial")
    while flows and (
        buffered >= MAX_BUFFERED_PACKETS or (len(flows) >= 8192 and k not in flows)
    ):
        if pipeline:
            pipeline.early_flushes += 1
        close_flow(next(iter(flows)), "partial")
    if k not in flows:
        flows[k] = _empty_flow()
    flows.move_to_end(k)
    f = flows[k]
    f["proto"] = k[1]
    if f["src"] is None:
        # A first-observed SYN-ACK identifies the probable server, but the
        # initial SYN was not captured. Midstream slices remain partial.
        if tcp and flags & dpkt.tcp.TH_SYN and flags & dpkt.tcp.TH_ACK:
            f["src"], f["dst"], f["sport"], f["dport"] = dst, src, dport, sport
        else:
            f["src"], f["dst"], f["sport"], f["dport"] = src, dst, sport, dport
        f["initial_syn"] = bool(syn_start)
        if tcp:
            f["first_flags"] = flags & 0x3F
    if interface_context is not None:
        interface_context.observe(f)
    buffered += 1
    f["t"].append(ts)

    forward = (src, sport) == (f["src"], f["sport"])
    if forward:
        f["ft"].append(ts)
        f["f_lens"].append(plen)
        if tcp and f["win_fwd"] == -1:
            f["win_fwd"] = window
    else:
        f["bt"].append(ts)
        f["b_lens"].append(plen)
        if tcp and f["win_bwd"] == -1:
            f["win_bwd"] = window

    if tcp:
        if not forward:
            if flags & dpkt.tcp.TH_SYN and flags & dpkt.tcp.TH_ACK:
                f["reverse_syn_ack"] = True
            if flags & dpkt.tcp.TH_RST:
                f["reverse_rst"] = True
        f["fin"] += int(bool(flags & 0x01))
        f["syn"] += int(bool(flags & 0x02))
        f["rst"] += int(bool(flags & 0x04))
        f["psh"] += int(bool(flags & 0x08))
        f["ack"] += int(bool(flags & 0x10))
        f["urg"] += int(bool(flags & 0x20))


def _stat_list(arr):
    if not arr:
        return 0.0, 0.0, 0.0, 0.0
    a = np.asarray(arr, dtype=float)
    return float(a.max()), float(a.min()), float(a.mean()), float(a.std())


def _iat_stats(times):
    if len(times) < 2:
        return 0.0, 0.0, 0.0, 0.0
    gaps = np.diff(np.sort(np.asarray(times, dtype=float)))
    return float(gaps.mean()), float(gaps.std()), float(gaps.max()), float(gaps.min())


def summarize(f, end="partial"):
    t = np.asarray(f["t"], dtype=float)
    dur = max(float(t.max() - t.min()), 1e-3)
    fp, bp = len(f["f_lens"]), len(f["b_lens"])
    fb, bb = float(sum(f["f_lens"])), float(sum(f["b_lens"]))
    n_tot = max(fp + bp, 1)
    tb = fb + bb

    fmax, fmin, fmean, fstd = _stat_list(f["f_lens"])
    bmax, bmin, bmean, bstd = _stat_list(f["b_lens"])
    imean, istd, imax, imin = _iat_stats(f["t"])
    fimean, fistd, _, _ = _iat_stats(f["ft"])
    bimean, bistd, _, _ = _iat_stats(f["bt"])

    feats = dict(
        dst_port=f["dport"],
        duration=dur,
        fwd_pkts=fp,
        bwd_pkts=bp,
        fwd_bytes=fb,
        bwd_bytes=bb,
        fwd_pkt_max=fmax,
        fwd_pkt_min=fmin,
        fwd_pkt_mean=fmean,
        fwd_pkt_std=fstd,
        bwd_pkt_max=bmax,
        bwd_pkt_min=bmin,
        bwd_pkt_mean=bmean,
        bwd_pkt_std=bstd,
        pkt_rate=n_tot / dur,
        byte_rate=tb / dur,
        iat_mean=imean,
        iat_std=istd,
        iat_max=imax,
        iat_min=imin,
        fwd_iat_mean=fimean,
        fwd_iat_std=fistd,
        bwd_iat_mean=bimean,
        bwd_iat_std=bistd,
        fin_cnt=f["fin"],
        syn_cnt=f["syn"],
        rst_cnt=f["rst"],
        psh_cnt=f["psh"],
        ack_cnt=f["ack"],
        urg_cnt=f["urg"],
        avg_pkt_size=tb / n_tot,
        bytes_ratio=fb / (bb + 1.0),
        init_win_fwd=f["win_fwd"],
        init_win_bwd=f["win_bwd"],
    )
    state = "datagram" if f["proto"] == "UDP" else "partial"
    if f["proto"] == "TCP" and f["initial_syn"]:
        if f["reverse_syn_ack"]:
            state = "responded"
        elif f["reverse_rst"]:
            state = "refused"
        elif end == "idle" and bp == 0 and fp == f["syn"] and f["ack"] == 0 and fb == 0:
            state = "unanswered"
    return dict(
        src=f["src"],
        dst=f["dst"],
        features=feats,
        proto=f["proto"],
        collector="scapy",
        **({"first_flags": f["first_flags"]} if "first_flags" in f else {}),
        capture_state=state,
        ts=float(t.max()),
    )


def send(row):
    row["uid"] = uuid.uuid4().hex
    attempts = 3 if mode == "live" else 5
    for attempt in range(attempts):
        try:
            response = client.post(API + mode, json=row)
        except httpx.TransportError:
            if attempt == attempts - 1:
                raise
            time.sleep(2**attempt)
            continue
        if (
            mode == "live"
            and response.status_code in (429, 502, 503, 504)
            and attempt < attempts - 1
        ):
            time.sleep(2**attempt)
            continue
        if response.status_code == 429 and mode == "replay" and attempt < 4:
            time.sleep(16)
            continue
        response.raise_for_status()
        return


def emit(f, end="partial"):
    global diagnostic_count
    row = summarize(f, end)
    if "identity" in f:
        row["identity"] = f["identity"]
    if pipeline is None:
        send(row)
    else:
        pipeline.submit(row)
    if (
        diagnostic_writer is not None
        and diagnostic_count < DIAGNOSTIC_LIMIT
        and not (pipeline and pipeline.diagnostic_error)
    ):
        # Local diagnostics intentionally include even rows lost to sender
        # backpressure. Never save endpoints, app names, timestamps or payloads.
        record = {
            k: row[k]
            for k in ("features", "proto", "capture_state", "first_flags")
            if k in row
        }
        try:
            diagnostic_writer.write(json.dumps(record, allow_nan=False) + "\n")
            diagnostic_writer.flush()
        except OSError:
            if pipeline is None:
                raise
            pipeline.diagnostic_error = True
            print(
                "Diagnostic write failed. Monitoring continues. Check free space.",
                flush=True,
            )
        else:
            diagnostic_count += 1
            if diagnostic_count in (1, DIAGNOSTIC_LIMIT):
                print(f"Saved {diagnostic_count} diagnostic observations.", flush=True)


def zeek(row):
    if row.get("proto") not in ("tcp", "udp"):
        return None
    dur = float(row.get("duration", 0))
    a, b = row["orig_pkts"], row["resp_pkts"]
    return dict(
        src=row["id.orig_h"],
        dst=row["id.resp_h"],
        ts=float(row["ts"]) + dur,
        proto=row["proto"].upper(),
        collector="zeek",
        features=dict(
            dst_port=row["id.resp_p"],
            duration=dur,
            fwd_pkts=a,
            bwd_pkts=b,
            fwd_bytes=row["orig_ip_bytes"],
            bwd_bytes=row["resp_ip_bytes"],
            pkt_rate=(a + b) / max(0.001, dur),
        ),
    )


def flush(all_flows=False, now=None):
    now = time.time() if now is None else now
    for k in sorted(flows, key=lambda key: flows[key]["t"][-1]):
        idle = now - flows[k]["t"][-1] > 5
        if all_flows or idle:
            close_flow(k, "idle" if idle and not all_flows else "partial")


def live_capture(adapter, client, *, report_dir=None):
    """One uninterrupted sniffer, one ordered flow builder, one delivery worker."""
    from scapy.all import AsyncSniffer

    global pipeline
    ready = threading.Event()
    stopping = threading.Event()

    def heartbeat(payload):
        response = client.post(
            "http://127.0.0.1:8765/api/collector/health", json=payload, timeout=2
        )
        response.raise_for_status()

    def received(packet):
        worker.accept(
            decode(packet.time, packet.original or bytes(packet), worker.rejected)
        )

    worker = Pipeline(
        send, heartbeat, lambda: diagnostic_count if diagnostic_writer else None
    )
    if diagnostic_writer is not None and getattr(diagnostic_writer, "name", None):
        target = Path(diagnostic_writer.name)
        if target.parent.resolve() == Path("data").resolve() and re.fullmatch(
            SAMPLE_NAME, target.name
        ):
            worker.diagnostic_file = target.name
    pipeline = worker
    sniffer = AsyncSniffer(
        iface=adapter, prn=received, store=False, started_callback=ready.set
    )
    previous = signal.signal(signal.SIGINT, lambda *_: stopping.set())
    started = False
    failed = True
    try:
        sniffer.start()
        deadline = time.monotonic() + 15
        while not ready.wait(0.1):
            if not sniffer.thread.is_alive():
                sniffer.join()
                raise RuntimeError("Capture failed to start")
            if time.monotonic() > deadline:
                raise RuntimeError(
                    "Capture startup timed out. Check the adapter and Npcap."
                )
        worker.begin()
        started = True
        print("Passively observing:", adapter, "| Ctrl+C stops collection.", flush=True)
        last = time.monotonic()
        while not stopping.is_set() and worker.error is None:
            if not sniffer.thread.is_alive():
                sniffer.join()
                raise RuntimeError(
                    "Capture socket closed unexpectedly. Check your adapter."
                )
            try:
                header = worker.take()
            except queue.Empty:
                watermark = time.time()
            else:
                process(header)
                # Never expire a flow by wall time while its reply is queued.
                watermark = header.ts
            if time.monotonic() - last >= 1:
                flush(now=watermark)
                last = time.monotonic()
        failed = False
    finally:
        worker.phase = "draining"
        try:
            if ready.is_set() and sniffer.running and sniffer.thread.is_alive():
                sniffer.stop(join=False)
                sniffer.join(timeout=5)
                if sniffer.thread.is_alive():
                    raise RuntimeError("Capture thread failed to stop")
            if started:
                while not worker.packets.empty():
                    process(worker.take())
                flush(True)
        except BaseException:
            failed = True
            raise
        finally:
            try:
                if started:
                    worker.finish(failed)
            finally:
                pipeline = None
                signal.signal(signal.SIGINT, previous)
                if report_dir is not None:
                    if not started:
                        worker.phase = "failed"
                    save_report(worker, report_dir)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(
        description="Use only on networks you are authorized to observe"
    )
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--iface")
    group.add_argument("--pcap")
    group.add_argument("--zeek", help="Zeek conn.log in JSON Lines format")
    ap.add_argument(
        "--apps",
        action="store_true",
        help="Opt in to local Windows TCP executable names in stored live observations",
    )
    ap.add_argument(
        "--diagnostics",
        type=Path,
        help="Optional live feature-only JSONL file (new file, max 2000 observations)",
    )
    args = ap.parse_args()
    if args.diagnostics and not args.iface:
        ap.error("--diagnostics requires --iface")
    if args.apps and not args.iface:
        ap.error("--apps requires --iface")
    mode = "live" if args.iface else "replay"
    key = (
        os.getenv("BX_SENSOR_KEY")
        or json.loads(Path("data/access.json").read_text())["sensor"]
    )
    with httpx.Client(
        headers={"Authorization": "Bearer " + key},
        trust_env=False,
        timeout=3 if mode == "live" else 10,
    ) as client:
        if args.zeek:
            with open(args.zeek) as file:
                for line in file:
                    if line.strip():
                        row = zeek(json.loads(line))
                        if row:
                            send(row)
        elif args.pcap:
            with open(args.pcap, "rb") as file:
                packets = dpkt.pcap.Reader(file)
                if packets.datalink() != dpkt.pcap.DLT_EN10MB:
                    raise SystemExit("Ethernet PCAP required")
                marker = 0
                for ts, pkt in packets:
                    if float(ts) - marker >= 2:
                        marker = float(ts)
                        for k in sorted(flows, key=lambda key: flows[key]["t"][-1]):
                            if marker - flows[k]["t"][-1] > 5:
                                close_flow(k, "idle")
                    on_packet(ts, pkt)
            flush(True)
        else:
            from scapy.all import conf
            from scapy.interfaces import resolve_iface

            from core.launcher import claim_capture

            capture_lock = claim_capture()
            adapter = resolve_iface(args.iface)
            info = interface_info(adapter, conf.route.routes)
            if info:
                interface_context = InterfaceContext(*info, apps=args.apps)
                print(
                    "Sensor IPv4:",
                    info[0],
                    "| Gateway:",
                    info[1] or "Unknown",
                    flush=True,
                )
                if args.apps:
                    print(
                        "Windows TCP app lookup:",
                        "enabled"
                        if interface_context.backend
                        else interface_context.mode,
                        flush=True,
                    )
            else:
                print(
                    "Adapter has no known IPv4 address. Device and app labels unavailable.",
                    flush=True,
                )

            if args.diagnostics:
                try:
                    diagnostic_writer = args.diagnostics.open("x", encoding="utf-8")
                except FileExistsError:
                    ap.error("Diagnostic file already exists. Choose a new name.")
                print("Private feature diagnostics:", args.diagnostics, flush=True)
            try:
                live_capture(adapter, client, report_dir=Path("data"))
            finally:
                if diagnostic_writer is not None:
                    diagnostic_writer.close()
                    print(
                        f"Saved {diagnostic_count} observations to {args.diagnostics}",
                        flush=True,
                    )
