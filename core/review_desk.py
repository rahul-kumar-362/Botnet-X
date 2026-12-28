"""Bounded, read-only views of committed live observations. No scoring or blocking."""

from collections import Counter
import time
from sqlalchemy import select, func
from core.store import read_view
from core.triage import build
from core.live import CAPTURE_POLICY
from core.store import flows, reviews
from core.validation import annotate, shadow_result, rule_summary

CURRENT = 5000
PRIOR = 10000
WINDOW = 3600
STATES = ("unanswered", "refused", "partial", "responded", "datagram", "other")


def signature(r):
    identity = r.get("identity") or {}
    return (
        identity.get("address"),
        r["src"],
        r["dst"],
        r["proto"],
        r["port"],
        identity.get("app"),
        identity.get("lookup"),
        r.get("model"),
    )


def state(r):
    x = r.get("capture_state")
    return x if x in STATES else "other"


def reason(r):
    if r.get("alert"):
        return "alert"
    if r.get("capture_gap"):
        return "gap"
    status = shadow_result(r)
    if status in ("class", "ambiguous"):
        return "suggestion"
    if state(r) in ("unanswered", "refused"):
        return "failure"
    if r.get("shadow_error"):
        return "unscored"
    if status == "unfamiliar":
        return "unfamiliar"
    return "other"


ORDER = ("alert", "gap", "suggestion", "failure", "unscored", "unfamiliar", "other")


def group(current, previous, anchor, truncated=False, prior_truncated=False):
    history = Counter(
        signature(row) for row in previous if row.get("policy") == CAPTURE_POLICY
    )
    items = {}
    totals = Counter()
    states = {k: Counter() for k in STATES}
    bins = [0] * 12
    for fid, r, label in current:
        if r.get("policy") != CAPTURE_POLICY:
            totals["other_policy"] += 1
            continue
        sig = signature(r)
        if sig not in items:
            sensor, src, dst, proto, port, app, lookup, model = sig
            items[sig] = dict(
                sensor=sensor,
                src=src,
                dst=dst,
                proto=proto,
                port=port,
                app=app,
                lookup=lookup,
                model=model,
                prior=history[sig],
                counts=Counter(),
                states=Counter(),
                first=r["ts"],
                last=r["ts"],
                members=[],
                volume=0,
                bins=[0] * 12,
            )
        g = items[sig]
        t = r["ts"]
        slot = min(11, max(0, int((t - anchor + WINDOW) / 300)))
        bins[slot] += 1
        g["bins"][slot] += 1
        g["first"] = min(g["first"], t)
        g["last"] = max(g["last"], t)
        g["volume"] += r["bytes"]
        tag = reason(r)
        status = shadow_result(r)
        s = state(r)
        verified = label if label in ("threat", "expected") else None
        measures = ["rows", status or "no_score"]
        if verified:
            measures.append(verified)
        if r["alert"]:
            measures.append("alerts")
        if r.get("capture_gap"):
            measures.append("gaps")
        if r.get("shadow_error"):
            measures.append("errors")
        if r.get("reverse_packets") is not None:
            measures.append("reverse" if r["reverse_packets"] else "one_way")
        if not verified and tag != "other":
            measures.append("pending")
        totals.update(measures)
        g["counts"].update(measures)
        states[s].update(measures)
        g["states"][s] += 1
        g["members"].append([fid, t, tag, s, verified])
    groups = list(items.values())
    for g in groups:
        g["members"].sort(key=lambda m: (ORDER.index(m[2]), bool(m[4]), -m[1], -m[0]))
        g["focus"] = g["members"][0][2]
    groups.sort(
        key=lambda g: (ORDER.index(g["focus"]), -g["counts"]["pending"], -g["last"])
    )
    return dict(
        anchor=anchor,
        scanned=len(current),
        limited=truncated,
        prior_scanned=sum(history.values()),
        prior_limited=prior_truncated,
        totals=dict(totals),
        states=states,
        bins=bins,
        groups=groups,
        lanes=build(groups),
    )


def desk(db, now=None):
    now = time.time() if now is None else now
    cutoff = now - WINDOW
    f = flows.c
    order = (f.ts.desc(), f.id.desc())
    with db.connect() as conn:
        read_view(conn)
        assessed = rule_summary(conn, reviews)
        total, ceiling = conn.execute(
            select(func.count(), func.max(f.id)).where(*alert_filter(now))
        ).one()
        current = conn.execute(
            select(f.id, f.body, reviews.c.label)
            .select_from(flows.outerjoin(reviews, f.uid == reviews.c.uid))
            .where(f.source == "live", f.ts >= cutoff, f.ts <= now)
            .order_by(*order)
            .limit(CURRENT + 1)
        ).all()
        # Decode only the fields needed for the signature. Historical explanations
        # and prediction sets never need to cross the database boundary here.
        previous = (
            conn.execute(
                select(
                    f.body["policy"].as_string().label("policy"),
                    f.body["identity"].label("identity"),
                    f.body["src"].as_string().label("src"),
                    f.body["dst"].as_string().label("dst"),
                    f.body["proto"].as_string().label("proto"),
                    f.body["port"].as_integer().label("port"),
                    f.body["model"].as_string().label("model"),
                )
                .where(f.source == "live", f.ts < cutoff, f.ts >= cutoff - 86400)
                .order_by(*order)
                .limit(PRIOR + 1)
            )
            .mappings()
            .all()
        )
    report = group(
        current[:CURRENT],
        previous[:PRIOR],
        now,
        len(current) > CURRENT,
        len(previous) > PRIOR,
    )

    report["rule_reviews"] = assessed
    report["alert_scope"] = dict(
        total=total,
        ceiling=ceiling or 0,
        outside=max(0, total - report["totals"].get("alerts", 0)),
    )
    return report


def alert_filter(anchor):
    f = flows.c
    return (
        f.source == "live",
        f.ts.between(anchor - WINDOW, anchor),
        f.case_id.is_not(None),
        f.body["policy"].as_string() == CAPTURE_POLICY,
    )


def alert_page(db, anchor, ceiling, before=None):
    """Keyset paging by commit ID. Late arrivals wait for snapshot refresh."""
    f = flows.c
    query = select(f.id, f.ts, f.body, f.case_id).where(
        *alert_filter(anchor), f.id <= ceiling
    )
    if before is not None:
        query = query.where(f.id < before)
    with db.connect() as c:
        page = c.execute(query.order_by(f.id.desc()).limit(51)).all()
    return dict(
        rows=[
            dict(
                id=r.id,
                ts=r.ts,
                case_id=r.case_id,
                **{k: r.body.get(k) for k in ("src", "dst", "port", "proto", "title")},
            )
            for r in page[:50]
        ],
        next=page[49].id if len(page) > 50 else None,
    )


def observation(db, fid, ts):
    with db.connect() as c:
        record = c.execute(
            select(flows.c.body, flows.c.case_id).where(
                flows.c.id == fid, flows.c.ts == ts, flows.c.source == "live"
            )
        ).first()
        if not record or record.body.get("policy") != CAPTURE_POLICY:
            return None
        row = dict(record.body, case_id=record.case_id)
        annotate(c, reviews, [row])
        return row
