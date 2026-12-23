"""GODMODE central control plane: telemetry, event storage, and read-only diagnostics."""

import json
import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from server.config import default_db_path, get_bool_env, get_int_env
from server.db import check_db_health, checkpoint_db, db_session, initialize_db
from server.models import HostIdPath, Report
from server.security import (
    RequestSizeLimitMiddleware,
    SecurityHeadersMiddleware,
    SlidingWindowLimiter,
    validate_request_auth,
)

BASE = Path(__file__).resolve().parents[1]
FRONTEND_DIR = BASE / "frontend"
STATIC_DIR = FRONTEND_DIR / "static"

DB = default_db_path()
TOKEN = os.environ.get("GODMODE_TOKEN", "")
STALE_SECONDS = get_int_env("GODMODE_STALE_SECONDS", 45, minimum=5, maximum=3600)
SAMPLE_RETENTION = get_int_env("GODMODE_SAMPLE_RETENTION", 1440, minimum=60, maximum=20160)
EVENT_RETENTION = get_int_env("GODMODE_EVENT_RETENTION", 5000, minimum=100, maximum=50000)
SNAPSHOT_RETENTION = get_int_env("GODMODE_SNAPSHOT_RETENTION", 100, minimum=5, maximum=500)
MAX_BODY_BYTES = get_int_env("GODMODE_MAX_BODY_BYTES", 524288, minimum=16384, maximum=5_242_880)
ENABLE_DOCS = get_bool_env("GODMODE_ENABLE_DOCS", default=True)

RATE_LIMIT_PER_MIN = get_int_env("GODMODE_RATE_LIMIT_PER_MIN", 120, minimum=10, maximum=5000)
AUTH_FAIL_LIMIT_PER_MIN = get_int_env("GODMODE_AUTH_FAIL_LIMIT_PER_MIN", 20, minimum=3, maximum=500)

API_LIMITER = SlidingWindowLimiter(max_requests=RATE_LIMIT_PER_MIN, window_seconds=60)
AUTH_FAIL_LIMITER = SlidingWindowLimiter(max_requests=AUTH_FAIL_LIMIT_PER_MIN, window_seconds=60)

LOG_LEVEL = os.environ.get("GODMODE_LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("godmode.server")


def initialize() -> None:
    """Initialize SQLite schema at the currently configured DB path."""
    initialize_db(DB)


def require(request: Request) -> None:
    """Enforce authentication, loopback restrictions, CSRF checks, and rate limits."""
    validate_request_auth(
        request,
        configured_token=TOKEN,
        auth_fail_limiter=AUTH_FAIL_LIMITER,
        api_limiter=API_LIMITER,
    )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Manage database schema initialization and clean WAL checkpointing."""
    initialize()
    logger.info("GODMODE control plane started")
    try:
        yield
    finally:
        checkpoint_db(DB)
        logger.info("GODMODE control plane stopped")


initialize()
app = FastAPI(
    title="GODMODE Control Plane",
    version="1.1.0",
    lifespan=lifespan,
    docs_url="/docs" if ENABLE_DOCS else None,
    redoc_url="/redoc" if ENABLE_DOCS else None,
    openapi_url="/openapi.json" if ENABLE_DOCS else None,
)
app.add_middleware(RequestSizeLimitMiddleware, max_bytes_getter=lambda: MAX_BODY_BYTES)
app.add_middleware(SecurityHeadersMiddleware)

if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    """Return a generic 500 error without exposing internal stack traces or paths."""
    logger.exception("Unhandled server exception: %s", type(exc).__name__)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    """Serve the browser dashboard HTML shell."""
    return FileResponse(FRONTEND_DIR / "index.html")


@app.post("/api/report", dependencies=[Depends(require)])
def report(r: Report) -> dict[str, object]:
    """Ingest a host telemetry report and update samples and lifecycle events."""
    now = time.time()
    data = r.model_dump()
    with db_session(DB) as conn:
        before = conn.execute("SELECT last_json FROM hosts WHERE id = ?", (r.id,)).fetchone()
        prior = json.loads(before["last_json"]) if before else None
        conn.execute(
            """
            INSERT INTO hosts(id, hostname, os, kernel, first_seen, last_seen, last_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                hostname = excluded.hostname,
                os = excluded.os,
                kernel = excluded.kernel,
                last_seen = excluded.last_seen,
                last_json = excluded.last_json
            """,
            (r.id, r.hostname, r.os, r.kernel, now, now, json.dumps(data)),
        )
        conn.execute(
            "INSERT INTO samples(host_id, at, cpu, memory, disk, payload) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                r.id,
                now,
                r.cpu,
                r.memory,
                r.disk,
                json.dumps({"uptime": r.uptime, "load": r.load}),
            ),
        )
        if not prior:
            conn.execute(
                "INSERT INTO events(host_id, at, level, category, message) VALUES (?, ?, ?, ?, ?)",
                (r.id, now, "info", "discovery", "Host joined fleet"),
            )
        else:
            old_containers = {x.get("name"): x.get("state") for x in prior.get("containers", [])}
            for item in r.containers:
                name = item.get("name")
                state = item.get("state")
                if name in old_containers and old_containers[name] != state:
                    conn.execute(
                        "INSERT INTO events(host_id, at, level, category, message) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (
                            r.id,
                            now,
                            "warning",
                            "container",
                            f"{name}: {old_containers[name]} → {state}",
                        ),
                    )
        for metric, value in [("CPU", r.cpu), ("Memory", r.memory), ("Disk", r.disk)]:
            prev = float(prior.get(metric.lower(), 0)) if prior else 0.0
            if value >= 90 and prev < 90:
                conn.execute(
                    "INSERT INTO events(host_id, at, level, category, message) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        r.id,
                        now,
                        "critical",
                        "threshold",
                        f"{metric} utilization reached {value:.1f}%",
                    ),
                )
        conn.execute(
            "DELETE FROM samples WHERE host_id = ? AND id NOT IN ("
            "SELECT id FROM samples WHERE host_id = ? ORDER BY at DESC, id DESC LIMIT ?)",
            (r.id, r.id, SAMPLE_RETENTION),
        )
        conn.execute(
            "DELETE FROM events WHERE id NOT IN ("
            "SELECT id FROM events ORDER BY at DESC, id DESC LIMIT ?)",
            (EVENT_RETENTION,),
        )
    return {"ok": True, "received": now}


@app.get("/api/overview", dependencies=[Depends(require)])
def overview() -> dict[str, object]:
    """Return all tracked hosts, online status, and recent fleet events."""
    now = time.time()
    with db_session(DB) as conn:
        hosts = [dict(x) for x in conn.execute("SELECT * FROM hosts ORDER BY hostname")]
        events = [
            dict(x) for x in conn.execute("SELECT * FROM events ORDER BY at DESC, id DESC LIMIT 80")
        ]
    for host in hosts:
        host["online"] = now - host["last_seen"] < STALE_SECONDS
        host["metrics"] = json.loads(host.pop("last_json"))
    return {"hosts": hosts, "events": events, "server_time": now}


@app.get("/api/history/{host_id}", dependencies=[Depends(require)])
def history(
    host_id: HostIdPath,
    hours: int = Query(default=24, ge=1, le=168),
) -> list[dict[str, object]]:
    """Return historical CPU, memory, and disk samples for a host."""
    cutoff = time.time() - 3600 * hours
    with db_session(DB) as conn:
        rows = conn.execute(
            "SELECT at, cpu, memory, disk FROM samples "
            "WHERE host_id = ? AND at > ? ORDER BY at DESC, id DESC LIMIT 1440",
            (host_id, cutoff),
        ).fetchall()
    return [dict(r) for r in reversed(rows)]


@app.post("/api/snapshots/{host_id}", dependencies=[Depends(require)])
def snapshot(host_id: HostIdPath) -> dict[str, int]:
    """Persist a point-in-time telemetry metadata snapshot for a known host."""
    with db_session(DB) as conn:
        host = conn.execute("SELECT last_json FROM hosts WHERE id = ?", (host_id,)).fetchone()
        if not host:
            raise HTTPException(status_code=404, detail="Unknown host")
        cur = conn.execute(
            "INSERT INTO snapshots(host_id, at, payload) VALUES (?, ?, ?)",
            (host_id, time.time(), host["last_json"]),
        )
        conn.execute(
            "DELETE FROM snapshots WHERE host_id = ? AND id NOT IN ("
            "SELECT id FROM snapshots WHERE host_id = ? ORDER BY at DESC, id DESC LIMIT ?)",
            (host_id, host_id, SNAPSHOT_RETENTION),
        )
        return {"id": int(cur.lastrowid)}


@app.get("/api/snapshots/{host_id}", dependencies=[Depends(require)])
def snapshots(host_id: HostIdPath) -> list[dict[str, object]]:
    """Return up to 25 most recent telemetry snapshots for a host."""
    with db_session(DB) as conn:
        rows = conn.execute(
            "SELECT id, at, payload FROM snapshots WHERE host_id = ? "
            "ORDER BY at DESC, id DESC LIMIT 25",
            (host_id,),
        ).fetchall()
    return [{"id": r["id"], "at": r["at"], "metrics": json.loads(r["payload"])} for r in rows]


@app.get("/api/diagnostics/{host_id}", dependencies=[Depends(require)])
def diagnostics(host_id: HostIdPath) -> dict[str, object]:
    """Compute read-only rule-based diagnostic findings from a host's latest report."""
    with db_session(DB) as conn:
        host = conn.execute(
            "SELECT last_json, last_seen FROM hosts WHERE id = ?", (host_id,)
        ).fetchone()
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    metrics = json.loads(host["last_json"])
    findings: list[dict[str, str]] = []
    if time.time() - host["last_seen"] > STALE_SECONDS:
        findings.append(
            {
                "severity": "critical",
                "title": "Telemetry offline",
                "detail": "Agent heartbeat is stale. Verify network access and agent process.",
            }
        )
    for key, label in [("cpu", "CPU"), ("memory", "Memory"), ("disk", "Root disk")]:
        value = float(metrics.get(key, 0))
        if value >= 90:
            findings.append(
                {
                    "severity": "critical",
                    "title": f"High {label}",
                    "detail": (f"{label} at {value:.1f}%. Inspect processes and recent workloads."),
                }
            )
        elif value >= 75:
            findings.append(
                {
                    "severity": "warning",
                    "title": f"Elevated {label}",
                    "detail": f"{label} at {value:.1f}%. Review trends before changes.",
                }
            )
    for item in metrics.get("containers", []):
        if item.get("state") not in ("running",):
            findings.append(
                {
                    "severity": "warning",
                    "title": "Container not running",
                    "detail": (
                        f"{item.get('name', 'Container')} state: {item.get('state', 'unknown')}"
                    ),
                }
            )
    return {
        "host_id": host_id,
        "findings": findings,
        "note": "Rule-based read-only diagnostics; not AI or a proof of root cause.",
    }


@app.get("/health")
def health() -> JSONResponse:
    """Return service health and SQLite readiness status."""
    db_ok = check_db_health(DB)
    if not db_ok:
        return JSONResponse(
            status_code=503,
            content={"status": "degraded", "db": "unavailable"},
        )
    return JSONResponse(
        status_code=200,
        content={"status": "ok", "db": "ok"},
    )
