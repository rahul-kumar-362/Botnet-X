"""Time-limited live response previews. Contains no network or firewall operations."""

from ipaddress import IPv4Address

from sqlalchemy import (
    JSON,
    Column,
    Float,
    Integer,
    Table,
    delete,
    insert,
    select,
    update,
)

from core.live import CAPTURE_POLICY

TTL = 900


def plan_table(metadata):
    return Table(
        "response_scopes",
        metadata,
        Column("case_id", Integer, primary_key=True),
        Column("scope", JSON, nullable=False),
        Column("expires", Float, nullable=False, index=True),
    )


def target(row):
    identity = row.get("identity") or {}
    if (
        row.get("collector") != "scapy"
        or row.get("policy") != CAPTURE_POLICY
        or row.get("capture_gap")
        or row.get("proto") != "TCP"
        or row.get("capture_state") not in ("unanswered", "refused", "responded")
        or identity.get("address") != row["src"]
        or not identity.get("gateway")
        or row["dst"] in (row["src"], identity["gateway"])
        or not 0 < row["port"] <= 65535
    ):
        return None
    dest = IPv4Address(row["dst"])
    if (
        not dest.is_global
        or dest.is_multicast
        or dest.is_reserved
        or dest.is_loopback
        or dest.is_link_local
    ):
        return None
    return dict(src=row["src"], dst=row["dst"], port=row["port"], proto="TCP")


def preview(conn, flows, plans, case, now):
    saved = (
        conn.execute(select(plans).where(plans.c.case_id == case["id"]))
        .mappings()
        .first()
    )
    current = target(case["latest"])
    if case["plan"] != "None" and not saved:
        return dict(
            reason="Older proposal without a saved scope. Withdraw it before starting a new simulation."
        )
    if not saved and current is None:
        return dict(
            reason="Requires an outbound TCP attempt from the sensor to a public IP, with gateway details and no reported capture gap."
        )
    scope = saved["scope"] if saved else current
    recent = conn.scalars(
        select(flows.c.body)
        .where(flows.c.source == "live", flows.c.ts.between(now - 3600, now + 5))
        .order_by(flows.c.ts.desc(), flows.c.id.desc())
        .limit(1000)
    ).all()
    rows = [r for r in recent if all(r.get(k) == v for k, v in scope.items())]
    return dict(
        scope=scope,
        expires=saved["expires"] if saved else None,
        changed=current != scope,
        scanned=len(recent),
        matching=len(rows),
        unflagged=sum(not r["alert"] for r in rows),
        apps=len(
            {r["identity"]["app"] for r in rows if (r.get("identity") or {}).get("app")}
        ),
        unknown=sum(not (r.get("identity") or {}).get("app") for r in rows),
        bytes=sum(r["bytes"] for r in rows),
    )


def expire(conn, plans, cases, audit, now):
    due = conn.execute(select(plans).where(plans.c.expires <= now)).mappings().all()
    for item in due:
        cid = item["case_id"]
        conn.execute(delete(plans).where(plans.c.case_id == cid))
        conn.execute(
            update(cases)
            .where(cases.c.id == cid)
            .values(plan="None", version=cases.c.version + 1)
        )
        conn.execute(
            insert(audit).values(
                ts=now,
                case_id=cid,
                source="live",
                actor="system",
                action="Expired",
                note="The 15-minute simulation window ended. No traffic was blocked.",
            )
        )
