"""Exercise the real desk API with bounded, artificial local history. No network I/O."""

from tempfile import TemporaryDirectory
from contextlib import chdir
from concurrent.futures import ThreadPoolExecutor
import json, time
from unittest.mock import patch
from sqlalchemy import insert
from fastapi.testclient import TestClient
from service import create_app, ROLES
from core.detector import Detector, Flow
from core.review_desk import CURRENT, PRIOR
from core.store import flows
from core.schema import FEATURES


def trial():
    with (
        TemporaryDirectory() as scratch,
        chdir(scratch),
        patch("service.active_bundle", return_value=None),
    ):
        app = create_app(
            db_url="sqlite:///data/console.db", tokens={k: k * 12 for k in ROLES}
        )
        db = app.state.store.db
        now = time.time()
        sample = Flow(
            src="192.0.2.1",
            dst="198.51.100.1",
            proto="TCP",
            collector="scapy",
            capture_state="unanswered",
            uid="synthetic-row",
            ts=now,
            features=dict(
                dict.fromkeys(FEATURES, 0),
                dst_port=443,
                duration=1,
                fwd_pkts=1,
                syn_cnt=1,
                pkt_rate=1,
            ),
        )
        template = Detector(live=True).score(sample)

        def build(index):
            t = (
                now
                - 10
                - (index * 0.6 if index <= CURRENT else 3600 + (index - CURRENT) * 5)
            )
            uid = f"artificial-{index}"
            return dict(
                source="live",
                uid=uid,
                ts=t,
                case_id=42 if index == CURRENT else None,
                body=dict(
                    template,
                    alert=index == CURRENT,
                    ts=t,
                    uid=uid,
                    dst=f"198.51.100.{1 + index % 100}",
                    port=443 + (index // 100) % 50,
                ),
            )

        n = CURRENT + PRIOR + 2
        try:
            with db.begin() as conn:
                for i in range(0, n, 500):
                    conn.execute(
                        insert(flows), [build(x) for x in range(i, min(n, i + 500))]
                    )
            with TestClient(app) as client, ThreadPoolExecutor(max_workers=1) as pool:

                def read():
                    t0 = time.perf_counter()
                    r = client.get(
                        "/api/desk",
                        headers={"Authorization": "Bearer " + "viewer" * 12},
                    )
                    r.raise_for_status()
                    duration = time.perf_counter() - t0
                    report = r.json()
                    assert report["limited"] and report["prior_limited"]
                    assert (
                        report["scanned"] == CURRENT
                        and report["prior_scanned"] == PRIOR
                    )
                    scope = report["alert_scope"]
                    assert scope["outside"] == scope["total"] == 1
                    alerts = client.get(
                        "/api/desk/alerts",
                        params={
                            "anchor": report["anchor"],
                            "ceiling": scope["ceiling"],
                        },
                        headers={"Authorization": "Bearer " + "viewer" * 12},
                    )
                    assert alerts.json()["rows"][0]["case_id"] == 42
                    assert sum(report["bins"]) == CURRENT
                    # Each concurrent insert joins the first group and evicts one older row.
                    groups = report["groups"]
                    members = [m[0] for g in groups for m in g["members"]]
                    assert len(members) == len(set(members)) == CURRENT
                    ids = [
                        i
                        for lane in report["lanes"]
                        for bundle in lane["bundles"]
                        for i in bundle
                    ]
                    assert sorted(ids) == list(range(len(groups)))
                    assert sum(lane["rows"] for lane in report["lanes"]) == CURRENT
                    extra = sum(i > n for i in members)
                    assert len(groups) == CURRENT - extra
                    assert sum(g["counts"]["rows"] for g in groups) == CURRENT
                    return dict(
                        seconds=round(duration, 3),
                        bytes=len(r.content),
                        groups=len(report["groups"]),
                    )

                before = read()
                assert before["groups"] == CURRENT
                pending = pool.submit(read)
                for i in range(100):
                    response = client.post(
                        "/api/flows/live",
                        headers={"Authorization": "Bearer " + "sensor" * 12},
                        json=dict(
                            sample.model_dump(mode="json"),
                            uid=f"extra-test-{i}",
                            ts=time.time(),
                        ),
                    )
                    response.raise_for_status()
                    assert not response.json()["duplicate"]
                during = pending.result()
                after = read()
                assert after["groups"] == CURRENT - 100
                from sqlalchemy import select, func

                with db.connect() as conn:
                    assert (
                        conn.scalar(select(func.count()).select_from(flows)) == n + 100
                    )
                print(
                    json.dumps(
                        dict(
                            seed=n,
                            first=before,
                            concurrent=during,
                            final=after,
                            verified_writes=100,
                        )
                    )
                )
        finally:
            db.dispose()


if __name__ == "__main__":
    trial()
