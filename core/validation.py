"""Human review of retained observations, independent of incident decisions."""

from time import time as time_now

from sqlalchemy import (
    Column,
    Float,
    Index,
    Integer,
    String,
    Table,
    delete,
    func,
    insert,
    select,
    update,
)

from core.live import CAPTURE_POLICY


def review_table(metadata):
    table = Table(
        "flow_reviews",
        metadata,
        Column("uid", String(100), primary_key=True),
        Column("ts", Float, nullable=False),
        Column("model", String(100), nullable=False),
        Column("policy", String(30), nullable=False),
        Column("label", String(20), nullable=False),
        Column("actor", String(20), nullable=False),
        Column("version", Integer, nullable=False),
        Column("rule_alert", Integer, nullable=False),
        Column("model_review", Integer, nullable=False),
    )
    Index("by_review_model", table.c.model, table.c.policy, table.c.ts)
    return table


class ReviewError(Exception):
    pass


def shadow_result(event):
    # Treat an abstention as a request for review, never as a confirmed attack.
    if (
        event.get("model_mode") != "shadow"
        or event.get("collector") != "scapy"
        or event.get("policy") != CAPTURE_POLICY
        or not event.get("model")
        or "prediction_set" not in event
    ):
        return None
    status = event.get("shadow_status")
    if status in ("unknown_suspect", "unknown_attack"):
        return "unfamiliar"
    if status == "ambiguous":
        return "ambiguous"
    if status == "known" and len(event["prediction_set"]) == 1:
        return "benign" if event["prediction_set"][0] == "BENIGN" else "class"
    return None


def reviewable(row):
    # Native packet observations can be verified even with no research model.
    return (
        row.get("collector") == "scapy"
        and row.get("policy") == CAPTURE_POLICY
        and bool(row.get("uid"))
    )


def set_review(conn, flows, table, uid, label, version, actor):
    row = conn.scalar(
        select(flows.c.body).where(flows.c.source == "live", flows.c.uid == uid)
    )
    if not row:
        raise KeyError
    result = shadow_result(row)
    if not reviewable(row):
        raise ReviewError("This observation is outside the current packet policy.")
    previous = conn.scalar(select(table.c.version).where(table.c.uid == uid)) or 0
    if version != previous:
        raise ReviewError("Review changed. Reopen the flow to see the latest label.")
    values = dict(
        label=label,
        version=previous + 1,
        ts=time_now(),
        actor=actor,
        model=row["model"] if result is not None else "",
        policy=row["policy"],
        rule_alert=int(row["alert"]),
        model_review=int(result is not None and result != "benign"),
    )
    if previous:
        conn.execute(update(table).where(table.c.uid == uid).values(**values))
    else:
        conn.execute(insert(table).values(uid=uid, **values))
    return dict(label=label, version=values["version"], actor=actor, ts=values["ts"])


def annotate(conn, table, items):
    eligible = {}
    for event in items:
        if result := shadow_result(event):
            event["assessment"] = result
        if reviewable(event):
            event["reviewable"] = True
            eligible[event["uid"]] = event
    # The same observation can appear in the timeline and in a card. Attach
    # reviews by uid only to actual live observations in this query.
    ids = list(eligible)
    for i in range(0, len(ids), 450):
        for rec in conn.execute(
            select(table).where(table.c.uid.in_(ids[i : i + 450]))
        ).mappings():
            eligible[rec["uid"]]["review"] = {
                k: rec[k] for k in ("label", "version", "actor", "ts")
            }


def summary(conn, table, model):
    if not model:
        return None
    cols = table.c
    result = {
        label: dict(total=0, alerts=0, suggested=0) for label in ("expected", "threat")
    }
    for label, total, alerts, suggested in conn.execute(
        select(
            cols.label,
            func.count(),
            func.sum(cols.rule_alert),
            func.sum(cols.model_review),
        )
        .where(
            cols.model == model,
            cols.policy == CAPTURE_POLICY,
            cols.label.in_(("expected", "threat")),
        )
        .group_by(cols.label)
    ):
        result[label] = dict(total=total, alerts=alerts, suggested=suggested)
    return dict(model=model, policy=CAPTURE_POLICY, **result)


def rule_summary(conn, table):
    cols = table.c
    result = {k: dict(total=0, alerts=0) for k in ("expected", "threat")}
    for label, n, alerts in conn.execute(
        select(cols.label, func.count(), func.sum(cols.rule_alert))
        .where(cols.policy == CAPTURE_POLICY, cols.label.in_(("expected", "threat")))
        .group_by(cols.label)
    ):
        result[label] = dict(total=n, alerts=alerts)
    return result


def prune_reviews(conn, flows, table, before):
    conn.execute(
        delete(table).where(
            table.c.uid.in_(
                select(flows.c.uid).where(flows.c.source == "live", flows.c.ts < before)
            )
        )
    )
