"""SQLite backups and safe restore to a new file. Keep all exports private."""

import argparse
import os
from pathlib import Path
import sqlite3
from contextlib import closing
import time
from core.store import Store, flows, reviews
from sqlalchemy import create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import SQLAlchemyError


def preview_prune(engine, source, before):
    pred = (flows.c.source == source, flows.c.ts < before)
    with engine.connect() as conn:
        n = conn.scalar(select(func.count()).select_from(flows).where(*pred))
        labelled = (
            conn.scalar(
                select(func.count())
                .select_from(reviews)
                .where(reviews.c.uid.in_(select(flows.c.uid).where(*pred)))
            )
            if source == "live"
            else 0
        )
    return n, labelled


def preview_engine(url):
    config = make_url(url)
    if config.get_backend_name() == "sqlite":
        path = Path(config.database or "")
        if not path.is_file():
            raise SystemExit("Missing local database. Check the working folder.")
        return create_engine(
            "sqlite://",
            creator=lambda: sqlite3.connect(
                path.resolve().as_uri() + "?mode=ro", uri=True
            ),
        )
    return create_engine(config)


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
        url = os.getenv("BX_DATABASE_URL", "sqlite:///data/console.db")
        cutoff = time.time() - args.days * 86400
        engine = preview_engine(url)
        try:
            n, labels = preview_prune(engine, args.source, cutoff)
        except SQLAlchemyError:
            raise SystemExit(
                "Cannot read the database. Check your configuration. No changes made."
            ) from None
        finally:
            engine.dispose()
        print(
            f"{args.source} older than {args.days} day(s) | {n} flow rows | {labels} review records"
        )
        print("Incident summaries and audit entries remain. The file may not shrink.")
        if not args.apply:
            print(
                "Preview only. Back up first. Use --apply only if deletion is intended."
            )
        elif n:
            db = Store(url)
            try:
                print("Removed flow rows:", db.prune(args.source, cutoff))
            finally:
                db.db.dispose()
    elif os.getenv("BX_DATABASE_URL"):
        p.error("For a custom database, use its native backup tools.")
    elif args.cmd == "backup":
        backup("data/console.db", args.output)
    else:
        backup(args.input, args.output)
