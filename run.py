import argparse
from pathlib import Path
import threading
import webbrowser
import uvicorn
from service import create_app

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--container", action="store_true")
    p.add_argument("--no-browser", action="store_true")
    args = p.parse_args()
    if not (Path(__file__).resolve().parent / "web/dist/index.html").exists():
        raise SystemExit(
            "Build the UI first. Run npm ci and npm run build inside web/."
        )
    app = create_app()
    print(
        "Botnet-X | http://127.0.0.1:8765 | Private keys in data/access.json. Keep this file private.",
        flush=True,
    )
    if not (args.container or args.no_browser):
        threading.Timer(2, lambda: webbrowser.open("http://127.0.0.1:8765")).start()
    uvicorn.run(
        app,
        host="0.0.0.0" if args.container else "127.0.0.1",
        port=8765,
        proxy_headers=False,
        access_log=False,
    )
