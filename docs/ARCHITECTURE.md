# Architecture Overview

GODMODE is a lightweight, read-only distributed Linux observability prototype built around two runtime processes and a browser dashboard.

## System Topology

```mermaid
flowchart LR
    subgraph Hosts["Linux Hosts (Fedora / Ubuntu)"]
        A1["agent/main.py<br/>psutil + systemctl + docker ps"]
        A2["agent/main.py<br/>psutil + systemctl + docker ps"]
    end

    subgraph ControlPlane["GODMODE Control Plane (:8383)"]
        MW["SecurityHeadersMiddleware<br/>RequestSizeLimitMiddleware"]
        AUTH["Auth, CSRF & Rate Limiter<br/>server/security.py"]
        API["FastAPI Endpoints<br/>server/main.py"]
        DB[("SQLite WAL<br/>hosts, samples, events, snapshots")]
        UI["Static Dashboard<br/>frontend/index.html + static/*"]
    end

    A1 -- "POST /api/report<br/>x-godmode-token" --> MW
    A2 -- "POST /api/report<br/>x-godmode-token" --> MW
    Browser["Operator Browser"] -- "GET / & /api/*" --> MW
    MW --> AUTH --> API
    API --> DB
    API --> UI
```

## Module Responsibilities

| Component | Purpose |
| --------- | ------- |
| [agent/main.py](../agent/main.py) | Read-only collector gathering CPU, memory, disk, process, systemd, Docker container, interface, and listening socket telemetry on a configurable interval. |
| [server/config.py](../server/config.py) | Bounded environment configuration parsers and security constants. |
| [server/db.py](../server/db.py) | SQLite connection lifecycle (`db_session`), WAL initialization, foreign keys, `busy_timeout`, health probes, and shutdown checkpointing. |
| [server/models.py](../server/models.py) | Pydantic validation for `Report` and `host_id` path parameters, clamping numeric bounds and rejecting nested object payloads or forbidden keys. |
| [server/security.py](../server/security.py) | Constant-time token auth, direct loopback enforcement, proxy-header rejection, CSRF validation, per-IP sliding-window rate limits, request size limits, and CSP/security headers. |
| [server/main.py](../server/main.py) | FastAPI application wiring, lifespan hooks, telemetry ingestion, overview, history, snapshots, rule-based diagnostics, and health readiness endpoints. |
| [frontend/index.html](../frontend/index.html) | Accessible HTML shell and modal dialog for token entry. |
| [frontend/static/app.js](../frontend/static/app.js) | Pure DOM-API renderer (`textContent`/`replaceChildren`, zero `innerHTML`) polling overview, history, and diagnostics every 5 seconds. |
| [frontend/static/styles.css](../frontend/static/styles.css) | Dark-mode responsive layout with WCAG-accessible focus outlines and reduced-motion support. |

## SQLite Data Model & Retention

```mermaid
erDiagram
    hosts ||--o{ samples : "host_id"
    hosts ||--o{ events : "host_id"
    hosts ||--o{ snapshots : "host_id"

    hosts {
        TEXT id PK
        TEXT hostname
        TEXT os
        TEXT kernel
        REAL first_seen
        REAL last_seen
        TEXT last_json
    }
    samples {
        INTEGER id PK
        TEXT host_id FK
        REAL at
        REAL cpu
        REAL memory
        REAL disk
        TEXT payload
    }
    events {
        INTEGER id PK
        TEXT host_id FK
        REAL at
        TEXT level
        TEXT category
        TEXT message
    }
    snapshots {
        INTEGER id PK
        TEXT host_id FK
        REAL at
        TEXT payload
    }
```

- **Sample retention:** Bounded per host (`GODMODE_SAMPLE_RETENTION`, default `1440` rows ≈ 2 hours at 5-second cadence).
- **Event retention:** Bounded globally (`GODMODE_EVENT_RETENTION`, default `5000` rows).
- **Snapshot retention:** Bounded per host (`GODMODE_SNAPSHOT_RETENTION`, default `100` rows; `GET /api/snapshots/{host_id}` returns up to 25 most recent).
- **Host liveness:** A host is marked `online` when `server_time - last_seen < GODMODE_STALE_SECONDS` (default `45` seconds).

## Security Boundaries

1. **Loopback vs. network access:** When `GODMODE_TOKEN` is unset, requests are accepted **only** from direct loopback peers without proxy forwarding headers, and unsafe HTTP methods require loopback `Origin`/`Referer`/`Sec-Fetch-Site`.
2. **Placeholder rejection:** Leaving `GODMODE_TOKEN=REPLACE_WITH_RANDOM_TOKEN` causes protected routes to fail closed with `HTTP 503`.
3. **Container isolation:** Docker Compose runs the control plane with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `tmpfs` `/tmp`, non-root user `godmode` (`uid 10001`), and `127.0.0.1:8383` host binding.
