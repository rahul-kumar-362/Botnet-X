"""Use an isolated copy of the actual collector for a bounded Ethernet PCAP audit."""

import argparse
import importlib.util
import json
import struct
import io
from pathlib import Path
from contextlib import contextmanager
from urllib.parse import urlsplit

import httpx
import pandas as pd

from training.shadow import compare

MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),
    b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),
    b"\xa1\xb2\x3c\x4d": (">", 1e9),
}


def extract(file, max_packets=100000, max_bytes=128 * 1024 * 1024, max_windows=5000):
    if not (
        1 <= max_packets <= 1000000
        and 24 <= max_bytes <= 1024**3
        and 1 <= max_windows <= 20000
    ):
        raise ValueError("Check the audit limits.")
    spec = importlib.util.spec_from_file_location(
        "audit_collector", Path(__file__).resolve().parents[1] / "capture.py"
    )
    collector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(collector)
    records = []
    states = []

    def emit(f, end):
        if len(records) < max_windows:
            observation = collector.summarize(f, end)
            records.append(observation["features"])
            states.append(observation["capture_state"])

    collector.emit = emit
    header = file.read(24)
    if len(header) != 24 or header[:4] not in MAGICS:
        raise ValueError(
            "Expected an uncompressed classic PCAP. Check for a login or HTML download page."
        )
    order, scale = MAGICS[header[:4]]
    if struct.unpack(order + "I", header[-4:])[0] & 65535 != 1:
        raise ValueError("Ethernet PCAP required.")
    marker = 0
    n = 0
    used = 24
    decoded = 0
    stop = "byte limit"
    while used + 16 <= max_bytes:
        if n >= max_packets or len(records) >= max_windows:
            stop = "packet or window limit"
            break
        part = file.read(16)
        if not part:
            stop = "end of file"
            break
        if len(part) != 16:
            raise ValueError("Truncated record header.")
        sec, frac, size, original = struct.unpack(order + "IIII", part)
        used += 16
        if not 0 < size <= min(original, 1024 * 1024) or frac >= scale:
            raise ValueError("Malformed or oversize packet record.")
        if used + size > max_bytes:
            break
        raw = file.read(size)
        if len(raw) != size:
            raise ValueError("Truncated packet.")
        used += size
        n += 1
        ts = sec + frac / scale
        if ts - marker >= 2:
            collector.flush(now=ts)
            marker = ts
        row = collector.decode(ts, raw)
        if row is not None:
            decoded += 1
            collector.process(row)
    # Exclude open windows when stopping in the middle of the capture.
    pending = len(collector.flows)
    if stop == "end of file":
        collector.flush(all_flows=True)
    if not records:
        raise ValueError("No closed IPv4 TCP/UDP windows within this prefix.")
    return (
        pd.DataFrame(records),
        states,
        dict(
            records=n,
            bytes_consumed=used,
            decoded=decoded,
            stop=stop,
            open_at_boundary=pending,
            window_limit=max_windows,
            window_limit_reached=len(states) == max_windows,
        ),
    )


class Stream(io.RawIOBase):
    def __init__(self, chunks):
        super().__init__()
        self.chunks = iter(chunks)
        self.left = b""

    def readable(self):
        return True

    def readinto(self, b):
        if not self.left:
            self.left = next(self.chunks, b"")
        n = min(len(b), len(self.left))
        b[:n] = self.left[:n]
        self.left = self.left[n:]
        return n


@contextmanager
def source(location):
    if "://" not in location:
        with Path(location).open("rb") as f:
            yield f
        return
    url = urlsplit(location)
    if (
        url.scheme != "https"
        or url.hostname not in ("cicresearch.ca", "www.cicresearch.ca", "www.unb.ca")
        or url.port not in (None, 443)
        or url.username
        or url.password
    ):
        raise ValueError("Use a direct official CIC HTTPS link or a local file.")
    try:
        with httpx.stream(
            "GET",
            location,
            timeout=60,
            follow_redirects=False,
            headers={"Accept-Encoding": "identity"},
        ) as r:
            if (
                r.status_code != 200
                or r.headers.get("content-encoding", "identity") != "identity"
            ):
                raise ValueError(
                    "Link needs authorization, redirects, or returned compressed content. Use a local file."
                )
            with io.BufferedReader(Stream(r.iter_raw(65536))) as f:
                yield f
    except httpx.HTTPError:
        raise ValueError(
            "CIC stream unavailable. Use a local classic PCAP or retry later."
        ) from None


def audit(location, models, limit=100000):
    with source(location) as f:
        frame, states, meta = extract(f, max_packets=limit)
    result = compare(frame, states, models)
    result.update(input="PCAP prefix", capture=meta)
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("pcap", nargs="?")
    p.add_argument("--models", type=Path, required=True)
    p.add_argument("--packets", type=int, default=100000)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    if not args.pcap:
        import getpass

        args.pcap = getpass.getpass("Official PCAP link (hidden): ")
    result = audit(args.pcap, args.models, args.packets)
    with args.output.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2, allow_nan=False)
    print(result["capture"])
