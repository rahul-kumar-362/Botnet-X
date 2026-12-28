"""Single-writer incident store. SQLite for one machine, PostgreSQL for persistent installs."""

import time
from contextlib import contextmanager
from copy import copy
from threading import RLock

from sqlalchemy import (
    JSON,
    Column,
    Float,
    Index,
    Integer,
    MetaData,
    String,
    Table,
    UniqueConstraint,
    create_engine,
    case,
    cast,
    literal_column,
    BigInteger,
    delete,
    event,
    func,
    insert,
    select,
    update,
)

from core import rehearsal, validation

metadata = MetaData()
reviews = validation.review_table(metadata)
plans = rehearsal.plan_table(metadata)


def identity():
    return Column("id", Integer, primary_key=True)


def source():
    return Column("source", String(10), nullable=False)


def timestamp():
    return Column("ts", Float, nullable=False)


flows = Table(
    "flows",
    metadata,
    identity(),
    source(),
    timestamp(),
    Column("uid", String(100)),
    Column("case_id", Integer, index=True),
    Column("body", JSON),
    UniqueConstraint("source", "uid"),
)
Index("by_time", flows.c.source, flows.c.ts)
cases = Table(
    "incidents",
    metadata,
    identity(),
    source(),
    timestamp(),
    Column("first", Float),
    Column("src", String(50)),
    Column("title", String(100)),
    Column("risk", Integer),
    Column("count", Integer),
    Column("state", String(20)),
    Column("plan", String(20)),
    Column("version", Integer),
    Column("latest", JSON),
)
Index("by_actor", cases.c.source, cases.c.src, cases.c.title, cases.c.ts)
audit = Table(
    "audit",
    metadata,
    identity(),
    source(),
    timestamp(),
    Column("case_id", Integer, index=True),
    Column("actor", String(20)),
    Column("action", String(40)),
    Column("note", String(500)),
)


def traffic_series(c, where, anchor):
    """Hourly totals in 5s bins. Keep older policies separate. Bound response size."""
    from core.live import CAPTURE_POLICY

    offset = (flows.c.ts - (anchor - 3600)) / 5
    bucket = cast(
        func.floor(offset) if c.dialect.name == "postgresql" else offset, Integer
    )
    current = case((flows.c.body["policy"].as_string() == CAPTURE_POLICY, 1), else_=0)
    size = func.coalesce(cast(flows.c.body["bytes"].as_string(), BigInteger), 0)
    alert = flows.c.body["alert"].as_boolean()
    query = (
        select(
            bucket,
            current,
            func.count(),
            func.sum(size),
            func.sum(case((alert, 1), else_=0)),
            func.sum(case((alert, size), else_=0)),
        )
        .where(*where)
        .group_by(literal_column("1"), literal_column("2"))
    )
    return [
        [min(719, index), policy, int(n), int(volume), int(flagged), int(flag_bytes)]
        for index, policy, n, volume, flagged, flag_bytes in c.execute(query)
    ]


class Conflict(Exception):
    pass


def read_view(c):
    """Pin multi-query reports to one committed view, including SQLite legacy mode."""
    if c.dialect.name == "postgresql":
        c.execution_options(isolation_level="REPEATABLE READ")
    elif (
        c.dialect.name == "sqlite" and not c.connection.driver_connection.in_transaction
    ):
        c.exec_driver_sql("BEGIN")


@contextmanager
def live_state(source, flow, detector):
    """Undo live rule state on failed SQL or commit. Caller holds the writer lock."""
    if source != "live" or not getattr(detector, "live", False):
        yield
        return
    tracker = detector.capture_tracker
    clock = detector.clock
    src = str(flow.src)
    keys = [src]
    if src not in tracker.hist and len(tracker.hist) >= 4096:
        keys.append(min(tracker.last_ts, key=tracker.last_ts.get))
    saved = [
        (m, k, copy(m.get(k)))
        for m in (tracker.hist, tracker.udp_hist, tracker.risk, tracker.last_ts)
        for k in keys
    ]
    try:
        yield
    except BaseException:
        detector.clock = clock
        for m, k, value in saved:
            if value is None:
                m.pop(k, None)
            else:
                m[k] = value
        raise


class Store:
    def __init__(self, url):
        self.db = create_engine(url, pool_pre_ping=True)
        self.lock = RLock()
        if self.db.dialect.name == "sqlite":

            @event.listens_for(self.db, "connect")
            def configure(c, _):
                c.execute("PRAGMA journal_mode=WAL")
                c.execute("PRAGMA busy_timeout=5000")

        metadata.create_all(self.db)

    def ingest(self, source, flow, detector):
        with self.lock, live_state(source, flow, detector), self.db.begin() as c:
            prev = c.execute(
                select(flows.c.id, flows.c.case_id).where(
                    flows.c.source == source, flows.c.uid == flow.uid
                )
            ).first()
            if prev:
                return dict(id=prev.id, case_id=prev.case_id, duplicate=True)
            row = detector.score(flow)
            cid = None
            if row["alert"]:
                rec = (
                    c.execute(
                        select(cases)
                        .where(
                            cases.c.source == source,
                            cases.c.src == row["src"],
                            cases.c.title == row["title"],
                            func.coalesce(
                                cases.c.latest["policy"].as_string(), "legacy"
                            )
                            == row.get("policy", "legacy"),
                            cases.c.state != "Resolved",
                            cases.c.ts.between(row["ts"] - 600, row["ts"] + 600),
                        )
                        .order_by(cases.c.ts.desc())
                        .limit(1)
                    )
                    .mappings()
                    .first()
                )
                if rec:
                    cid = rec["id"]
                    c.execute(
                        update(cases)
                        .where(cases.c.id == cid)
                        .values(
                            ts=max(rec["ts"], row["ts"]),
                            first=min(rec["first"], row["ts"]),
                            count=rec["count"] + 1,
                            risk=max(row["risk"], rec["risk"]),
                            latest=row if row["ts"] >= rec["ts"] else rec["latest"],
                            version=rec["version"] + 1,
                        )
                    )
                else:
                    cid = c.execute(
                        insert(cases).values(
                            source=source,
                            ts=row["ts"],
                            first=row["ts"],
                            src=row["src"],
                            title=row["title"],
                            risk=row["risk"],
                            count=1,
                            state="Open",
                            plan="None",
                            version=1,
                            latest=row,
                        )
                    ).inserted_primary_key[0]
            fid = c.execute(
                insert(flows).values(
                    source=source, ts=row["ts"], uid=flow.uid, case_id=cid, body=row
                )
            ).inserted_primary_key[0]
            return dict(id=fid, case_id=cid, duplicate=False)

    def expire_plans(self):
        with self.lock, self.db.begin() as conn:
            rehearsal.expire(conn, plans, cases, audit, time.time())

    def change(self, cid, version, actor, action, note):
        self.expire_plans()
        with self.lock, self.db.begin() as c:
            rec = c.execute(select(cases).where(cases.c.id == cid)).mappings().first()
            if not rec:
                raise KeyError
            if rec["version"] != version:
                raise Conflict(
                    "This incident changed. Refresh and review the latest evidence."
                )
            state, plan = rec["state"], rec["plan"]
            if action == "Propose":
                if plan != "None" or state == "Resolved":
                    raise Conflict("Invalid proposal")
                plan = "Pending"
            elif action == "Approve":
                if plan != "Pending":
                    raise Conflict("No pending proposal")
                plan = "Simulated"
            elif action == "Withdraw":
                if plan == "None":
                    raise Conflict("No proposal")
                plan = "None"
            elif action == "Note":
                if not note:
                    raise Conflict("Enter a note")
            else:
                if action == "Resolved" and plan != "None":
                    raise Conflict("Withdraw the plan before resolving")
                if action == state:
                    raise Conflict("Already in this state")
                state = action
            if rec["source"] == "live" and action in ("Propose", "Approve", "Withdraw"):
                now = time.time()
                if action == "Withdraw":
                    c.execute(delete(plans).where(plans.c.case_id == cid))
                else:
                    preview = rehearsal.preview(c, flows, plans, rec, now)
                    if preview.get("reason") or preview["changed"]:
                        raise Conflict(
                            preview.get(
                                "reason", "Target changed. Withdraw and review again."
                            )
                        )
                    scope = preview["scope"]
                    if action == "Propose":
                        c.execute(
                            insert(plans).values(
                                case_id=cid, scope=scope, expires=now + rehearsal.TTL
                            )
                        )
                    else:
                        if (
                            actor != "admin"
                            or preview["expires"] is None
                            or preview["expires"] <= now
                        ):
                            raise Conflict(
                                "Approval requires an admin and an unexpired plan."
                            )
                        c.execute(
                            update(plans)
                            .where(plans.c.case_id == cid)
                            .values(expires=now + rehearsal.TTL)
                        )
                    prefix = f"Simulation only · {scope['src']} to {scope['dst']} TCP {scope['port']} · {preview['matching']}/{preview['scanned']} sampled flows · 15 min. "
                    note = (prefix + note)[:500]
            c.execute(
                update(cases)
                .where(cases.c.id == cid)
                .values(state=state, plan=plan, version=version + 1)
            )
            c.execute(
                insert(audit).values(
                    ts=time.time(),
                    case_id=cid,
                    source=rec["source"],
                    actor=actor,
                    action=action,
                    note=note,
                )
            )

    def review(self, uid, label, version, actor):
        with self.lock, self.db.begin() as c:
            result = validation.set_review(
                c, flows, reviews, uid, label, version, actor
            )
            fid, cid = c.execute(
                select(flows.c.id, flows.c.case_id).where(
                    flows.c.source == "live", flows.c.uid == uid
                )
            ).one()
            c.execute(
                insert(audit).values(
                    source="live",
                    ts=result["ts"],
                    case_id=cid,
                    actor=actor,
                    action="Observation review",
                    note=f"Flow {fid} · {label} · revision {result['version']}",
                )
            )
            return result

    def timeline(self, cid):
        self.expire_plans()
        with self.lock, self.db.connect() as c:
            result = dict(
                events=[
                    x.body
                    for x in c.execute(
                        select(flows.c.body)
                        .where(flows.c.case_id == cid)
                        .order_by(flows.c.ts.desc())
                        .limit(50)
                    )
                ],
                history=[
                    dict(x)
                    for x in c.execute(
                        select(audit)
                        .where(audit.c.case_id == cid)
                        .order_by(audit.c.id.desc())
                        .limit(100)
                    ).mappings()
                ],
            )

            case = c.execute(select(cases).where(cases.c.id == cid)).mappings().first()
            if case and case["source"] == "live":
                result["preview"] = dict(
                    version=case["version"],
                    **rehearsal.preview(c, flows, plans, case, time.time()),
                )
                validation.annotate(c, reviews, result["events"])
            return result

    def snapshot(self, source, model_id=None):
        if source == "live":
            self.expire_plans()
        with self.db.connect() as c:
            read_view(c)
            now = time.time()
            latest = select(func.max(flows.c.ts)).where(flows.c.source == source)
            if source == "live":
                latest = latest.where(flows.c.ts <= now)
            end = c.scalar(latest)
            anchor = now if source == "live" else end or now
            where = (
                flows.c.source == source,
                flows.c.ts.between(anchor - 3600, anchor),
            )
            items = [
                dict(x.body, case_id=x.case_id)
                for x in c.execute(
                    select(flows.c.body, flows.c.case_id)
                    .where(*where)
                    .order_by(flows.c.ts.desc(), flows.c.id.desc())
                    .limit(1000)
                )
            ]
            incidents = [
                dict(x)
                for x in c.execute(
                    select(cases)
                    .where(cases.c.source == source)
                    .order_by(
                        (cases.c.plan != "None").desc(),
                        (cases.c.state == "Resolved").asc(),
                        cases.c.ts.desc(),
                    )
                    .limit(200)
                ).mappings()
            ]
            logs = [
                dict(x)
                for x in c.execute(
                    select(audit)
                    .where(audit.c.source == source)
                    .order_by(audit.c.id.desc())
                    .limit(100)
                ).mappings()
            ]
            series = traffic_series(c, where, anchor)
            total = sum(bin[2] for bin in series)
            review_summary = None
            if source == "live":
                validation.annotate(c, reviews, items)
                validation.annotate(c, reviews, [x["latest"] for x in incidents])
                review_summary = validation.summary(c, reviews, model_id)
            return dict(
                series=series,
                validation=review_summary,
                events=items,
                incidents=incidents,
                history=logs,
                anchor=anchor,
                last=end,
                total=total,
                source=source,
            )

    def prune(self, source, before):
        with self.lock, self.db.begin() as c:
            if source == "live":
                validation.prune_reviews(c, flows, reviews, before)
            return c.execute(
                delete(flows).where(flows.c.source == source, flows.c.ts < before)
            ).rowcount
