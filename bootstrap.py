"""Install on first use, reuse a working build offline until its inputs change."""

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path


def digest(paths):
    d = hashlib.sha256()
    for p in paths:
        d.update(p.read_bytes())
    return d.hexdigest()


def run(*args, cwd="."):
    subprocess.run(args, cwd=cwd, check=True)


if __name__ == "__main__":
    if sys.version_info[:2] != (3, 12) or sys.prefix == sys.base_prefix:
        raise SystemExit("Use the launcher with a Python 3.12 virtual environment.")
    web = Path("web")
    inputs = [
        web / f
        for f in [
            "package.json",
            "package-lock.json",
            "index.html",
            "tsconfig.json",
            "vite.config.ts",
        ]
    ] + sorted(p for p in (web / "src").rglob("*") if p.is_file())
    signature = digest([Path("requirements.txt"), *inputs])
    stamp = Path(sys.prefix) / "botnet-x-build"
    if (
        not stamp.exists()
        or stamp.read_text() != signature
        or not (web / "dist/index.html").exists()
    ):
        npm = shutil.which("npm.cmd" if sys.platform == "win32" else "npm")
        if not npm:
            raise SystemExit("Install Node.js 22.12+ with npm, then start again.")
        print(
            "Preparing the local installation. Initial setup needs Internet access.",
            flush=True,
        )
        run(sys.executable, "-m", "pip", "install", "-r", "requirements.txt")
        run(npm, "ci", "--no-audit", "--no-fund", cwd=web)
        run(npm, "run", "build", cwd=web)
        stamp.write_text(signature)
    if sys.platform == "win32":
        # subprocess quotes the executable path for Windows, including spaces.
        raise SystemExit(subprocess.call([sys.executable, "run.py", *sys.argv[1:]]))

    import os

    os.execv(sys.executable, [sys.executable, "run.py", *sys.argv[1:]])
