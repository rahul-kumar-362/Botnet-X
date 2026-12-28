"""Interactive launcher for the installed Windows console and its local collector."""

import os
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import httpx

from core.attribution import interface_info
from core.launcher import VERSION, sensor_key, server_status
from core.windows_checks import run_checks

APP = Path(__file__).resolve().parents[1]


def choose_adapter(devices, routes):
    options = []
    for device in devices:
        info = interface_info(device, routes)
        if info and not info[0].startswith("127."):
            options.append((device, info))
    if not options:
        raise SystemExit("No IPv4 adapter found. Check the connection and Npcap.")
    print("Select an adapter you have permission to monitor.")
    for n, (device, (ip, gateway)) in enumerate(options, 1):
        route = "  |  Gateway " + gateway if gateway else ""
        print(f"  {n}. {device.description or device.name}  |  {ip}{route}")
    while True:
        answer = input("Adapter number (Enter to cancel): ").strip()
        if not answer:
            return None
        if answer.isdecimal() and len(answer) <= 5 and 1 <= int(answer) <= len(options):
            return options[int(answer) - 1][0].network_name
        print("Choose one of the numbers above.")


def diagnostic_path():
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    return Path("data") / f"live-baseline-{stamp}.jsonl"


def launch():
    if sys.platform != "win32":
        raise SystemExit("Use run.py and capture.py separately outside Windows.")
    if not (APP / "web/dist/index.html").is_file():
        raise SystemExit("Run start.cmd once to build the console first.")
    with socket.socket() as check:
        reuse = check.connect_ex(("127.0.0.1", 8765)) == 0
    if reuse:
        with httpx.Client(trust_env=False, timeout=2) as check:
            status = server_status(check, sensor_key())
        if status == "busy":
            raise SystemExit(
                "Botnet-X already reports a running or draining collector. Leave it open. If stale, check both windows before restarting."
            )
        if status != "idle":
            raise SystemExit(
                "Port 8765 is busy. This installation could not verify that server. Check for an older console. No key was sent or process stopped."
            )
        if input(
            "Verified Botnet-X console is open. Restart just the collector? [y/N] "
        ).strip().lower() not in ("y", "yes"):
            return 0
    lookup_available = run_checks()
    from scapy.all import conf

    adapter = choose_adapter(conf.ifaces.values(), conf.route.routes)
    if not adapter:
        return 0
    apps = False
    if lookup_available:
        print(
            "Optional app matching stores executable names with local TCP records and in raw exports."
        )
        apps = input("Enable Windows app matching? [y/N] ").strip().lower() in (
            "y",
            "yes",
        )
    print(
        "Diagnostics save up to 2,000 flow summaries locally without IPs, apps or payloads."
    )
    diagnostics = input("Save a private diagnostic sample? [y/N] ").strip().lower() in (
        "y",
        "yes",
    )
    print(f"Botnet-X {VERSION} | Keep the dashboard and collector windows open.")
    if diagnostics:
        print("At 2,000 rows, open Model lab > My sample > Compare this session.")
    server = None
    if not reuse:
        server = subprocess.Popen(
            [sys.executable, str(APP / "run.py")],
            creationflags=subprocess.CREATE_NEW_CONSOLE,
        )
    with httpx.Client(trust_env=False, timeout=1) as client:
        for _ in range(1 if reuse else 120):
            if server and server.poll() is not None:
                raise SystemExit("Console startup failed. Check the server window.")
            if Path("data/access.json").is_file():
                try:
                    local_key = sensor_key()
                except SystemExit:
                    if reuse or server is None:
                        raise
                    time.sleep(0.5)
                    continue
                status = server_status(client, local_key)
                if status == "idle":
                    break
                if status == "busy":
                    raise SystemExit(
                        "Another collector is active. No new capture started."
                    )
            time.sleep(0.5)
        else:
            raise SystemExit("Could not verify the console. Check the server window.")
    print(
        "Ctrl+C here stops collection. Then Ctrl+C in the server window stops the console."
    )
    args = [sys.executable, str(APP / "capture.py"), "--iface", adapter]
    if apps:
        args.append("--apps")
    if diagnostics:
        args.extend(["--diagnostics", str(diagnostic_path())])
    collector = subprocess.Popen(args, env=dict(os.environ, BX_SENSOR_KEY=local_key))
    try:
        return collector.wait()
    except KeyboardInterrupt:
        # The collector receives the same console event and flushes pending observations.
        return collector.wait()


if __name__ == "__main__":
    try:
        raise SystemExit(launch())
    except (KeyboardInterrupt, EOFError):
        print("Cancelled.")
