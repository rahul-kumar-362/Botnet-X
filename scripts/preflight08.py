"""Preflight the extracted release and the existing local installation separately."""

from pathlib import Path
import os, hashlib, shutil, sqlite3, sys, json, importlib.util, re
from contextlib import closing
from datetime import datetime

APP = Path(__file__).resolve().parents[1]
MIB = 1024**2


def verify(folder):
    root = Path(folder).resolve()
    hashes = {}
    for line in (root / "SHA256SUMS.txt").read_text(encoding="utf8").splitlines():
        digest, _, name = line.partition("  ")
        path = (root / name).resolve()
        if not (
            re.fullmatch("[0-9a-f]{64}", digest)
            and name not in hashes
            and path.is_relative_to(root)
            and path.is_file()
        ):
            raise ValueError(
                "Invalid or incomplete release. Extract the original ZIP again."
            )
        with path.open("rb") as src:
            if hashlib.file_digest(src, "sha256").hexdigest() != digest:
                raise ValueError("File changed since packaging: " + name)
        hashes[name] = digest
    if not {
        "scripts/monitor.py",
        "capture.py",
        "run.py",
        "web/dist/index.html",
        "service.py",
        "launch-v11.cmd",
        "core/review_desk.py",
        "core/windows_checks.py",
        "core/session08.py",
        "core/triage.py",
        "scripts/check09.py",
        "lab09/results.json",
    }.issubset(hashes):
        raise ValueError("Incomplete file list. Extract the full release.")
    return len(hashes)


def local_keys(path):
    keys = json.loads(path.read_text(encoding="utf8"))
    if (
        not isinstance(keys, dict)
        or set(keys) != {"admin", "analyst", "sensor", "viewer"}
        or not all(
            isinstance(v, str) and v.isascii() and len(v) >= 32 for v in keys.values()
        )
        or len(set(keys.values())) != 4
    ):
        raise ValueError("Check the original data/access.json. Do not share it.")


def check_db(db):
    with closing(sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        if conn.execute("pragma quick_check").fetchone() != ("ok",):
            raise ValueError("SQLite check failed. Stop here and verify your backup.")
        if not {"flows", "incidents", "audit"}.issubset(
            {
                row[0]
                for row in conn.execute(
                    "select name from sqlite_master where type='table'"
                )
            }
        ):
            raise ValueError("Unexpected database. Check your installation folder.")
        return (
            conn.execute("pragma page_size").fetchone()[0]
            * conn.execute("pragma page_count").fetchone()[0]
        )


def backup_db(db, folder):
    from manage import backup

    size = check_db(db)
    folder.mkdir(exist_ok=True, parents=True)
    if shutil.disk_usage(folder).free < size + 512 * MIB:
        raise ValueError("Not enough space for backup and 512 MiB reserve.")
    dest = folder / datetime.now().strftime("console-%Y%m%d-%H%M%S-%f.db")
    backup(db, dest)
    return dest


def main():
    if sys.version_info[:2] != (3, 12):
        raise ValueError(
            "Use the Python 3.12 environment from your original installation."
        )
    print("Checking the v0.11 release...")
    print(verify(APP), "files match the packaged checksums.")
    missing = [
        k
        for k in (
            "scapy",
            "uvicorn",
            "fastapi",
            "sqlalchemy",
            "httpx",
            "numpy",
            "xgboost",
            "sklearn",
            "dpkt",
            "pandas",
        )
        if not importlib.util.find_spec(k)
    ]
    if missing:
        raise ValueError("Existing environment missing: " + ", ".join(missing))
    from scripts.check09 import exercise

    try:
        exercise()
    except Exception as exc:
        raise RuntimeError(
            "Synthetic packet check failed. No monitoring started. Check your installation and extract a fresh release. Diagnostic: "
            + type(exc).__name__
        ) from exc
    local_keys(Path("data/access.json"))
    active = Path("models/active")
    if active.exists():
        name = active.read_text().strip()
        bundle = active.parent / name / "bundle.pkl"
        if (
            not name.isalnum()
            or not bundle.is_file()
            or not bundle.resolve().is_relative_to(active.parent.resolve())
        ):
            raise ValueError(
                "Active model reference is invalid or missing. Check the original models folder."
            )
        print("Existing model selected:", name)
    else:
        print("No active model. Live monitoring will use rules only.")
    free = shutil.disk_usage("data").free
    print("Local space remaining:", free // MIB, "MiB")
    if free < 512 * MIB:
        raise ValueError(
            "Less than 512 MiB free. Free space before starting a new capture."
        )
    if (
        os.getenv("BX_DATABASE_URL", "sqlite:///data/console.db")
        == "sqlite:///data/console.db"
    ):
        db = Path("data/console.db")
        size = check_db(db)
        print("SQLite check passed. Database size:", (size + MIB - 1) // MIB, "MiB")
        print("A backup contains private records. Keep it on a trusted disk.")
        while True:
            reply = (
                input("Create a verified database backup? [Y/n/cancel] ")
                .strip()
                .lower()
            )
            if reply in ("y", "yes", ""):
                backup_db(db, Path("backups"))
                break
            if reply in ("n", "no"):
                break
            if reply == "cancel":
                return 0
    else:
        if input(
            "Custom database. Local backup skipped. Continue? [y/N] "
        ).lower().strip() not in ("y", "yes"):
            return 0
    from scripts.monitor import launch

    return launch()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (KeyboardInterrupt, EOFError):
        print("Cancelled.")
    except (ValueError, OSError, RuntimeError, sqlite3.Error, ImportError) as e:
        raise SystemExit("Unable to start: " + str(e)) from None
