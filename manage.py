"""SQLite backups and safe restore to a new file. Keep all exports private."""

import argparse
import os
from pathlib import Path
import sqlite3
from contextlib import closing
import time
from core.store import Store


def backup(src, dst):
    src = Path(src)
    dst = Path(dst)
    if not src.is_file():
        raise SystemExit("Source database not found")
    with closing(sqlite3.connect(src.resolve().as_uri() + "?mode=ro", uri=True)) as old:
        if old.execute("pragma integrity_check").fetchone() != ("ok",):
            raise RuntimeError("Integrity check failed")
        if not {"flows", "incidents", "audit"}.issubset(
            {
                r[0]
                for r in old.execute(
                    "select name from sqlite_master where type='table'"
                )
            }
        ):
            raise RuntimeError("Not a Botnet-X database")
        os.close(os.open(dst, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600))
        with closing(sqlite3.connect(dst)) as copy:
            old.backup(copy)
            if copy.execute("pragma integrity_check").fetchone() != ("ok",):
                raise RuntimeError("Backup verification failed")
    print("Verified copy:", dst)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    cmd = p.add_subparsers(dest="cmd", required=True)
    cmd.add_parser("backup").add_argument("output", type=Path)
    r = cmd.add_parser("restore")
    r.add_argument("input", type=Path)
    r.add_argument("output", type=Path)
    prune = cmd.add_parser("prune")
    prune.add_argument("source", choices=["live", "replay"])
    prune.add_argument("--days", required=True, type=int)
    prune.add_argument("--apply", action="store_true")
    args = p.parse_args()
    if args.cmd == "prune":
        if args.days < 1:
            p.error("Minimum retention is one day")
        if not args.apply:
            raise SystemExit(
                "No deletion performed. Back up first and pass --apply to delete older flow records. Incident summaries and audit logs remain."
            )
        db = Store(os.getenv("BX_DATABASE_URL", "sqlite:///data/console.db"))
        print(
            "Removed flow rows:", db.prune(args.source, time.time() - args.days * 86400)
        )
    elif os.getenv("BX_DATABASE_URL"):
        p.error("For a custom database, use its native backup tools.")
    elif args.cmd == "backup":
        backup("data/console.db", args.output)
    else:
        backup(args.input, args.output)
