"""Loopback-first, single worker API. No secrets or model files under the static root."""

import json
import os
import secrets
import shutil
import time
from collections import deque
from hmac import compare_digest
from pathlib import Path
from threading import Lock
from typing import Literal

import httpx
from fastapi import Query, Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text

from core.detector import Detector, Flow, active_bundle, indicators
from core.launcher import VERSION, status_proof
from core.live import CAPTURE_POLICY
from core.review_desk import alert_page, desk, observation
from core.monitor import population_shift
from core.pipeline import Health, HealthStore
from core.rhythm import RhythmTracker
from core.store import Conflict, Store
from core.validation import ReviewError

APP = Path(__file__).resolve().parent
Source = Literal["live", "replay"]
ROLES = ("admin", "analyst", "viewer", "sensor")


def keys():
    path = Path("data/access.json")
    if not path.exists():
        with open(path, "x", opener=lambda p, flags: os.open(p, flags, 0o600)) as f:
            json.dump({role: secrets.token_urlsafe(32) for role in ROLES}, f, indent=2)
    tokens = json.loads(path.read_text())
    if (
        set(tokens) != set(ROLES)
        or len(set(tokens.values())) != len(ROLES)
        or any(len(t) < 32 for t in tokens.values())
    ):
        raise RuntimeError("Invalid access key configuration")
    return tokens


class Change(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal[
        "Open", "Investigating", "Resolved", "Propose", "Approve", "Withdraw", "Note"
    ]
    version: int = Field(ge=1)
    note: str = Field(default="", max_length=500)


class ObservationReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    uid: str = Field(min_length=8, max_length=100, pattern=r"^[a-zA-Z0-9_.:-]+$")
    label: Literal["expected", "threat", "clear"]
    version: int = Field(ge=0)


def disk_status(db):
    try:
        root = Path("data")
        local = db.dialect.name == "sqlite" and db.url.database not in (
            None,
            ":memory:",
        )
        if local:
            dbfile = Path(db.url.database)
            root = dbfile.parent
            size = dbfile.stat().st_size
            try:
                size += Path(str(dbfile) + "-wal").stat().st_size
            except FileNotFoundError:
                pass
        else:
            size = None
        free = shutil.disk_usage(root).free // 1048576
        return dict(free_mib=free, database_bytes=size, low=free < 512)
    except OSError:
        return None


def create_app(db_url=None, tokens=None):
    Path("data").mkdir(exist_ok=True)
    tokens = tokens or keys()
    store = Store(db_url or os.getenv("BX_DATABASE_URL", "sqlite:///data/console.db"))
    bundle = active_bundle()
    detectors = {
        source: Detector(bundle, indicators(), live=source == "live")
        for source in ("live", "replay")
    }
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store = store
    collector = HealthStore()
    rhythms = RhythmTracker()
    session = None
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1", "testserver"]
    )
    limits = {k: deque() for k in (*ROLES, "invalid", "heartbeat")}
    lock = Lock()

    @app.middleware("http")
    async def headers(request: Request, call_next):
        if request.method == "POST":
            size = request.headers.get("content-length", "")
            if not size.isdecimal() or len(size) > 6 or int(size) > 16384:
                return JSONResponse(
                    {"detail": "Send one JSON record up to 16 KiB"}, 413
                )
            if not request.headers.get("content-type", "").startswith(
                "application/json"
            ):
                return JSONResponse({"detail": "JSON required"}, 415)
        r = await call_next(request)
        r.headers.update(
            {
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'self'; font-src 'self' data:; object-src 'none'; frame-ancestors 'none'; style-src 'self' 'unsafe-inline'; base-uri 'none'",
                "Cache-Control": "no-store",
            }
        )
        return r

    @app.exception_handler(RequestValidationError)
    async def invalid(_, exc):
        return JSONResponse({"detail": "Invalid request. Check the input schema."}, 422)

    def role(request: Request):
        header = request.headers.get("authorization", "").encode()
        match = next(
            (
                k
                for k, v in tokens.items()
                if compare_digest(header, ("Bearer " + v).encode())
            ),
            "invalid",
        )
        with lock:
            bucket = (
                "heartbeat"
                if match == "sensor" and request.url.path == "/api/collector/health"
                else match
            )
            window = limits[bucket]
            now = time.monotonic()
            while window and now - window[0] >= 60:
                window.popleft()
            if len(window) >= {"sensor": 6000, "invalid": 30, "heartbeat": 30}.get(
                bucket, 300
            ):
                raise HTTPException(429, "Request limit reached. Retry in one minute.")
            window.append(now)
        if match == "invalid":
            raise HTTPException(401, "Invalid access key")
        return match

    def user(actor=Depends(role)):
        if actor == "sensor":
            raise HTTPException(
                403, "Sensor keys can only submit observations and collector health"
            )
        return actor

    @app.get("/health")
    def health():
        with store.db.connect() as c:
            c.execute(text("SELECT 1"))
        return {"ok": True}

    @app.get("/launcher/{nonce}")
    def launcher(nonce: str):
        if len(nonce) != 48 or any(ch not in "0123456789abcdef" for ch in nonce):
            raise HTTPException(400, "Invalid launcher request")
        report = collector.snapshot()
        # A stale heartbeat can also mean a running collector is delayed.
        busy = bool(report and report["phase"] in ("running", "draining"))
        return dict(busy=busy, proof=status_proof(tokens["sensor"], nonce, busy))

    @app.post("/api/collector/health")
    def report_health(report: Health, actor=Depends(role)):
        if actor != "sensor":
            raise HTTPException(403, "Sensor key required")
        nonlocal rhythms, session
        with store.lock:
            if session != report.session:
                session = report.session
                rhythms = RhythmTracker()
            collector.update(report)
        return {"ok": True}

    compare_lock = Lock()

    @app.post("/api/lab07/compare")
    def compare_session(request: Request, actor=Depends(user)):
        if (
            actor not in ("admin", "analyst")
            or request.client is None
            or request.client.host not in ("127.0.0.1", "::1")
        ):
            raise HTTPException(403, "Local analyst access required")
        if not compare_lock.acquire(blocking=False):
            raise HTTPException(409, "Comparison already running")
        try:
            if not (APP / "lab07/compare.py").is_file():
                raise HTTPException(409, "Use compare-v07.cmd on the sensor computer.")
            from lab07.compare import local

            info = collector.snapshot()
            if (
                not info
                or info["diagnostics"] != 2000
                or info["diagnostic_error"]
                or not info["diagnostic_file"]
            ):
                raise HTTPException(
                    409,
                    "Wait for 2,000 saved observations or select a file with compare-v07.cmd.",
                )
            name = info["diagnostic_file"]
            folder = Path("data")
            path = folder / name
            if (
                folder.is_symlink()
                or path.is_symlink()
                or path.resolve().parent != folder.resolve()
                or not path.is_file()
                or path.stat().st_nlink != 1
            ):
                raise HTTPException(409, "The local sample is unavailable")
            result = local(path, APP / "shadow-v07")
            if (
                result["profiles"]["guard"]["total"]["rows"] != 2000
                or (collector.snapshot() or {}).get("diagnostic_file") != name
            ):
                raise HTTPException(
                    409, "Session changed or sample incomplete. Try again."
                )
            return result
        except (KeyError, ValueError, RuntimeError, OSError, TypeError):
            raise HTTPException(
                409, "Check the diagnostic and extracted model files locally."
            ) from None
        finally:
            compare_lock.release()

    @app.post("/api/flows/{source}")
    def ingest(source: Source, flow: Flow, actor=Depends(role)):
        if actor != "sensor":
            raise HTTPException(403, "Sensor key required")
        if source != "live" and flow.identity is not None:
            raise HTTPException(
                422, "Adapter context is only available for live capture"
            )
        if source == "live" and not -5 <= time.time() - flow.ts <= 120:
            raise HTTPException(422, "Use replay for historical observations")
        if source != "live":
            return store.ingest(source, flow, detectors[source])
        with store.lock:
            result = store.ingest(source, flow, detectors[source])
            # Count only successfully committed, distinct observations.
            if not result["duplicate"]:
                rhythms.capture(flow)
            return result

    desk_lock = Lock()

    @app.get("/api/desk")
    def review_desk(actor=Depends(user)):
        if not desk_lock.acquire(blocking=False):
            raise HTTPException(409, "Another snapshot is loading. Try again shortly.")
        try:
            return JSONResponse(desk(store.db))
        finally:
            desk_lock.release()

    @app.get("/api/desk/alerts")
    def list_alerts(
        anchor: float = Query(gt=0, allow_inf_nan=False),
        ceiling: int = Query(ge=0, le=9007199254740991),
        before: int | None = Query(None, gt=0, le=9007199254740991),
        actor=Depends(user),
    ):
        if anchor > time.time() + 5:
            raise HTTPException(422, "Invalid snapshot time")
        return JSONResponse(alert_page(store.db, anchor, ceiling, before))

    @app.get("/api/desk/flow/{fid}")
    def desk_flow(fid: int, ts: float, actor=Depends(user)):
        if not 0 < fid < 2**63 or not 0 < ts < 4102444800:
            raise HTTPException(422, "Invalid observation")
        item = observation(store.db, fid, ts)
        if item is None:
            raise HTTPException(
                404, "Observation is no longer available. Refresh the review desk."
            )
        return item

    @app.get("/api/overview/{source}")
    def overview(source: Source, actor=Depends(user)):
        result = store.snapshot(source, bundle["report"]["id"] if bundle else None)
        with store.lock:
            patterns = rhythms.snapshot(result["anchor"]) if source == "live" else None
        reports = [
            json.loads(p.read_text())
            for p in sorted(Path("models").glob("*/report.json"), reverse=True)[:10]
        ]
        return dict(
            **result,
            server_version=VERSION,
            disk=disk_status(store.db),
            shadow_health=detectors["live"].shadow_health()
            if source == "live"
            else None,
            rhythms=patterns,
            role=actor,
            collector=collector.snapshot() if source == "live" else None,
            shift=population_shift(result["events"]),
            reports=reports,
            model=bundle["report"] if bundle else None,
            capture_policy=CAPTURE_POLICY if source == "live" else None,
            watch=len(detectors[source].watch),
            ollama=bool(os.getenv("BX_OLLAMA_MODEL")),
        )

    @app.post("/api/reviews/live")
    def review(payload: ObservationReview, actor=Depends(user)):
        if actor not in ("analyst", "admin"):
            raise HTTPException(403, "Analyst or admin required")
        try:
            return store.review(payload.uid, payload.label, payload.version, actor)
        except KeyError:
            raise HTTPException(404, "Live observation unavailable")
        except ReviewError as exc:
            raise HTTPException(409, str(exc))

    @app.get("/api/incidents/{cid}")
    def evidence(cid: int, actor=Depends(user)):
        return store.timeline(cid)

    @app.post("/api/incidents/{cid}")
    def change(cid: int, payload: Change, actor=Depends(user)):
        if actor == "viewer" or (payload.action == "Approve" and actor != "admin"):
            raise HTTPException(403, "Insufficient role")
        try:
            store.change(
                cid, payload.version, actor, payload.action, payload.note.strip()
            )
        except KeyError:
            raise HTTPException(404, "Unknown incident")
        except Conflict as exc:
            raise HTTPException(409, str(exc))
        return {"ok": True}

    @app.get("/api/incidents/{cid}/summary")
    def summary(cid: int, actor=Depends(user)):
        name = os.getenv("BX_OLLAMA_MODEL")
        if not name:
            raise HTTPException(503, "Local assistant disabled")
        events = store.timeline(cid)["events"][:8]
        if not events:
            raise HTTPException(404, "No retained evidence")
        safe = [
            {
                k: r.get(k)
                for k in (
                    "title",
                    "rule",
                    "flags",
                    "port",
                    "proto",
                    "risk",
                    "p",
                    "prediction",
                )
            }
            for r in events
        ]
        try:
            res = httpx.post(
                "http://127.0.0.1:11434/api/generate",
                trust_env=False,
                timeout=45,
                json={
                    "model": name,
                    "stream": False,
                    "options": {"num_predict": 220},
                    "prompt": "Summarize these observations in plain English. Separate evidence from uncertainty. Suggest one verification step. Never claim containment. "
                    + json.dumps(safe),
                },
            )
            res.raise_for_status()
            return {"summary": res.json()["response"]}
        except (httpx.HTTPError, ValueError, KeyError):
            raise HTTPException(
                503, "Local Ollama unavailable. Check the model and service."
            )

    if (APP / "web/dist/index.html").is_file():
        app.mount("/", StaticFiles(directory=APP / "web/dist", html=True))
    return app
