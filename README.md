# ◈ GODMODE — Linux Digital Twin & Infrastructure Intelligence

[![Regression tests](https://github.com/cuzzaintit321/godmode-linux-digital-twin/actions/workflows/tests.yml/badge.svg)](https://github.com/cuzzaintit321/godmode-linux-digital-twin/actions/workflows/tests.yml)

![GODMODE Linux Digital Twin cover](assets/godmode-cover.png)

A runnable distributed **Linux observability prototype**. A Python read-only agent runs on each Fedora/Ubuntu host and sends CPU, memory, disk, process, systemd, Docker, network, and disk data to a central FastAPI control plane with SQLite persistence. The dark responsive browser dashboard provides fleet health, process inspection, a host/container relationship map, historical CPU trend, event history, snapshots, and basic rule-based diagnostics.

## Architecture & Source Map

- [`agent/`](agent/main.py) — Read-only host telemetry collector (`psutil`, allowlisted `systemctl` and `docker ps`).
- [`server/`](server/main.py) — Hardened FastAPI control plane, SQLite WAL persistence, security headers, rate limiting, and validation.
- [`frontend/`](frontend/index.html) — Accessible, CSP-strict (`'self'` only, zero `innerHTML`) browser dashboard.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System topology, SQLite schema, retention, and security boundaries.
- [`SECURITY.md`](SECURITY.md) — Security model, transport recommendations, and vulnerability disclosure policy.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Developer setup, code quality gates, and test guidelines.
- [`CHANGELOG.md`](CHANGELOG.md) — Release and hardening history.

## Start central server on yeet or your workstation

```bash
cd godmode-linux-digital-twin
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export GODMODE_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf 'Save token somewhere safe: %s\n' "$GODMODE_TOKEN"
uvicorn server.main:app --host 127.0.0.1 --port 8383 --no-server-header --no-proxy-headers
```

Open `http://127.0.0.1:8383`, click **Token**, and enter your saved token (stored in your browser tab's `sessionStorage` only). For remote browser access, use `ssh -L 8383:127.0.0.1:8383 yeet` on the workstation. Direct non-proxied loopback mode can run without `GODMODE_TOKEN` for quick local trials, but **always configure a token for LAN connectivity**.

## Run with Docker Compose

```bash
cp .env.example .env
python3 - <<'PY'
import pathlib, secrets
p = pathlib.Path('.env')
p.write_text(p.read_text().replace('REPLACE_WITH_RANDOM_TOKEN', secrets.token_urlsafe(32)))
PY
docker compose up -d --build
```

The Compose configuration binds `127.0.0.1:8383`, runs as non-root user `godmode` (`uid 10001`), mounts a read-only root filesystem with `cap_drop: ALL`, `no-new-privileges:true`, a `tmpfs` `/tmp`, memory/CPU limits, and a `/health` readiness check. Leaving `GODMODE_TOKEN=REPLACE_WITH_RANDOM_TOKEN` causes the server to fail closed (`HTTP 503`) until replaced.

## Run agent locally

Use a second terminal in the same project environment:

```bash
export GODMODE_TOKEN='PASTE_YOUR_TOKEN'
python -m agent.main --server http://127.0.0.1:8383 --once
python -m agent.main --server http://127.0.0.1:8383
```

## Add Fedora machines over your LAN (only on trusted network)

On the Ubuntu control-plane host, listen on `--host 0.0.0.0` **only if protected with `GODMODE_TOKEN` and a host firewall restricted to your LAN**. On each Fedora host copy `agent/` and `requirements.txt`, set up a Python virtual environment, use the *same token*, and run:

```bash
export GODMODE_TOKEN='PASTE_YOUR_TOKEN'
python -m agent.main --server http://192.168.1.130:8383
```

**Security warning:** HTTP with a static token is **not encrypted**. For reliable secure remote communication use WireGuard/Tailscale, SSH tunnels, or an HTTPS reverse proxy with authenticated access. Never expose this application or agent ingest API directly to the public internet. The dashboard is single-operator and the API token grants access to ingest and all reads. No RBAC, built-in TLS server, multi-user accounts, per-agent credentials, or signed payloads exist yet. Unauthenticated direct-loopback mode rejects proxy forwarding headers and cross-site browser origins; `GODMODE_ALLOW_UNAUTH_LAN` is intentionally unsupported and rejected (`403`).

## Configuration

See [`.env.example`](.env.example) for all environment variables, including:

| Variable | Default | Purpose |
| -------- | ------- | ------- |
| `GODMODE_TOKEN` | `""` | Shared secret required via `x-godmode-token` for network clients |
| `GODMODE_DB` | `data/godmode.sqlite` | SQLite database file path (WAL mode enabled) |
| `GODMODE_STALE_SECONDS` | `45` | Heartbeat age before a host is marked offline (`5–3600`) |
| `GODMODE_SAMPLE_RETENTION` | `1440` | Maximum stored samples per host (`60–20160`) |
| `GODMODE_EVENT_RETENTION` | `5000` | Maximum global event log rows (`100–50000`) |
| `GODMODE_SNAPSHOT_RETENTION` | `100` | Maximum stored metadata snapshots per host (`5–500`) |
| `GODMODE_MAX_BODY_BYTES` | `524288` | Maximum HTTP request body size in bytes |
| `GODMODE_RATE_LIMIT_PER_MIN` | `120` | Per-IP API request rate limit per minute |
| `GODMODE_AUTH_FAIL_LIMIT_PER_MIN` | `20` | Per-IP failed authentication limit per minute |
| `GODMODE_ENABLE_DOCS` | `1` | Set to `0` to disable `/docs`, `/redoc`, and `/openapi.json` |

## API Endpoints & Persistence

Endpoints:

- `GET /` — Browser dashboard UI
- `GET /health` — Service and SQLite readiness check (`200` `{"status":"ok","db":"ok"}` or `503`)
- `POST /api/report` — Ingest telemetry payload from an agent
- `GET /api/overview` — List hosts, online state, and latest 80 events
- `GET /api/history/{host_id}?hours=24` — Historical samples (`hours` 1–168)
- `POST /api/snapshots/{host_id}` — Save point-in-time host metadata snapshot
- `GET /api/snapshots/{host_id}` — List up to 25 most recent snapshots
- `GET /api/diagnostics/{host_id}` — Rule-based read-only diagnostic findings
- `/docs` — Interactive OpenAPI docs (disable via `GODMODE_ENABLE_DOCS=0`)

The SQLite database defaults to `data/godmode.sqlite` and is excluded from Git. Last `1440` samples per host are retained by default (approximately two hours at five-second intervals). `hours=24` is a query window, but retention limits results. Snapshots preserve metadata, **not files or backups**. The agent runs as your user and won't see processes/systemd/Docker info your user can't access. You should not add your user to Docker's group merely to make metrics work: Docker group grants broad root-equivalent permissions.

## Tests & Quality Checks

```bash
pip install -r requirements-dev.txt
ruff check .
ruff format --check .
bandit -r server agent -ll
pip-audit -r requirements.txt
pytest -v
```

## Product roadmap, not yet implemented

AI-assisted diagnosis, true network dependency discovery, 3D visualization, config diffs, fleet policies, isolated fault simulation, self-healing, and approved playbooks. The delivered version is **read-only except for writing its local telemetry/events/snapshots**.

## License

MIT

## Commercial Licensing

Existing MIT-licensed material remains available under the MIT license, including commercial use. Separately designated original proprietary material requires prior written authorization and agreed licensing fees for commercial use, redistribution, resale or white-label licensing, except as permitted by law or GitHub terms.

For pricing and licensing inquiries, visit [jasonpauledwards.com](https://jasonpauledwards.com/). See [LICENSE](LICENSE) for applicable terms.

## Automated Validation

[CI workflow](https://github.com/cuzzaintit321/godmode-linux-digital-twin/actions/workflows/tests.yml): Python lint (`ruff`), SAST (`bandit`), dependency audit (`pip-audit`), regression tests (`pytest`), Docker Compose validation, image build, and container `/health` smoke check. Verify host integration and network access controls separately.
