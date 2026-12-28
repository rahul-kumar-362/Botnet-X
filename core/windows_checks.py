"""Local Windows launcher checks. Never log socket data, names or process IDs."""

import errno
import os
import socket
import sys
import time
from pathlib import Path

from core.attribution import WindowsSockets
from core.launcher import claim_capture


def verify_lock():
    """Exercise the collector's actual lock, including the release on close."""
    with claim_capture():
        try:
            duplicate = claim_capture()
        except SystemExit as error:
            cause = error.__cause__
            if not isinstance(cause, OSError) or cause.errno not in {
                errno.EACCES,
                errno.EAGAIN,
                errno.EDEADLK,
            }:
                raise
        else:
            duplicate.close()
            raise SystemExit(
                "The folder permits two collectors. Use a local drive with working file locks."
            )
    # The collector acquires its own handle again before opening the adapter.
    with claim_capture():
        pass


def verify_owner():
    """Check attribution of one temporary IPv4 socket on this PC."""
    backend = WindowsSockets()
    address = "127.0.0.1"
    with socket.socket() as listener, socket.socket() as client:
        listener.settimeout(1)
        client.settimeout(1)
        listener.bind((address, 0))
        listener.listen(1)
        endpoint = listener.getsockname()
        client.connect(endpoint)
        connection, _ = listener.accept()
        with connection:
            key = (client.getsockname()[1], address, endpoint[1])
            for attempt in range(5):
                if attempt:
                    time.sleep(0.05)
                if backend.snapshot(address).get(key) == os.getpid():
                    name = backend.name(os.getpid())
                    return bool(
                        name
                        and name.casefold()
                        == os.path.basename(sys.executable).casefold()
                    )
    return False


def run_checks():
    """A broken lock prevents capture. Optional attribution may fail independently."""
    if sys.platform != "win32":
        raise SystemExit("These checks require native Windows.")
    print(
        "Checking Windows file locking and a local test connection. No app names are saved by this check."
    )
    try:
        Path("data").mkdir(exist_ok=True)
        verify_lock()
    except (SystemExit, OSError, ImportError) as exc:
        raise SystemExit(
            "[FAIL] Collector lock. Check for a running collector or a read-only or shared folder. Capture was not started."
        ) from exc
    print("[PASS] Collector lock")
    try:
        available = verify_owner()
    except (OSError, AttributeError, ValueError, ImportError, TypeError):
        available = False
    if available:
        print("[PASS] Windows TCP app lookup")
    else:
        print(
            "[WARN] Windows TCP app lookup unavailable. App matching is off for this session. Monitoring can continue."
        )
    return available
