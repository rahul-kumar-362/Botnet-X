"""Interactive launcher for the installed Windows console and its local collector."""

import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import httpx

from core.attribution import interface_info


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
    if not Path("web/dist/index.html").is_file():
        raise SystemExit("Run start.cmd once to build the console first.")
    with socket.socket() as check:
        if check.connect_ex(("127.0.0.1", 8765)) == 0:
            raise SystemExit(
                "Port 8765 is busy. If Botnet-X already shows Running, keep that session open. "
                "If it shows No signal, check the existing collector and server windows before restarting. "
                "This launcher has not stopped any processes."
            )
    from scapy.all import conf

    adapter = choose_adapter(conf.ifaces.values(), conf.route.routes)
    if not adapter:
        return 0
    print(
        "Optional app matching stores executable names with local TCP records and in raw exports."
    )
    apps = input("Enable Windows app matching? [y/N] ").strip().lower() in ("y", "yes")
    print(
        "Diagnostics save up to 2,000 flow summaries locally without IPs, apps or payloads."
    )
    diagnostics = input("Save a private diagnostic sample? [y/N] ").strip().lower() in (
        "y",
        "yes",
    )
    print("Botnet-X 0.4 | Starting a separate dashboard. Keep both windows open.")
    if diagnostics:
        print(
            "To compare this sample while monitoring, double-click diagnostics.cmd in the project folder."
        )
    server = subprocess.Popen(
        [sys.executable, "run.py"], creationflags=subprocess.CREATE_NEW_CONSOLE
    )
    with httpx.Client(trust_env=False, timeout=1) as client:
        for _ in range(120):
            if server.poll() is not None:
                raise SystemExit(
                    "Console startup failed. Run run.py directly to inspect the error."
                )
            try:
                response = client.get("http://127.0.0.1:8765/health")
                if response.is_success and response.json() == {"ok": True}:
                    break
            except (httpx.HTTPError, ValueError):
                pass
            time.sleep(0.5)
        else:
            raise SystemExit("Console did not become ready. Check the server window.")
    print(
        "Ctrl+C here stops collection. Then Ctrl+C in the server window stops the console."
    )
    args = [sys.executable, "capture.py", "--iface", adapter]
    if apps:
        args.append("--apps")
    if diagnostics:
        args.extend(["--diagnostics", str(diagnostic_path())])
    collector = subprocess.Popen(args)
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
