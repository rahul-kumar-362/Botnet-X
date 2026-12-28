"""Verify a local 0.10 server before offering to attach a Windows collector."""

import hmac
import json
import secrets
import sys
from pathlib import Path

import httpx

VERSION = "0.10.0"


def status_proof(secret, nonce, busy):
    data = f"botnet-x/collector/{VERSION}/{nonce}/{int(busy)}".encode("ascii")
    return hmac.digest(secret.encode(), data, "sha256").hex()


def server_status(client, secret):
    """Never send a bearer credential to a listener just because the port is busy."""
    nonce = secrets.token_hex(24)
    try:
        with client.stream(
            "GET",
            "http://127.0.0.1:8765/launcher/" + nonce,
            headers={"Accept-Encoding": "identity"},
        ) as response:
            if response.status_code != 200 or response.headers.get("content-encoding"):
                return None
            body = bytearray()
            for chunk in response.iter_raw(chunk_size=512):
                body.extend(chunk)
                if len(body) > 512:
                    return None
        reply = json.loads(body)
        if not isinstance(reply, dict) or type(reply.get("busy")) is not bool:
            return None
        busy = reply["busy"]
        if hmac.compare_digest(status_proof(secret, nonce, busy), reply.get("proof")):
            return "busy" if busy else "idle"
    except (ValueError, TypeError, httpx.HTTPError):
        pass
    return None


def sensor_key():
    try:
        value = json.loads(Path("data/access.json").read_text())["sensor"]
        if isinstance(value, str) and len(value) >= 32:
            return value
    except (OSError, KeyError, ValueError, TypeError):
        pass
    raise SystemExit("No valid local sensor key. Check the installation folder.")


def claim_capture():
    """Keep this handle open in the actual collector. Windows releases it on exit."""
    if sys.platform != "win32":
        return None
    import msvcrt

    handle = None
    try:
        handle = Path("data/collector.lock").open("a+b")
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError as exc:
        if handle is not None:
            handle.close()
        raise SystemExit(
            "Cannot lock data/collector.lock. Check for an existing collector and folder permissions. No process was stopped."
        ) from exc
    return handle
