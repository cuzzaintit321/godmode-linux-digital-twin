# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Modular control-plane architecture (`server/config.py`, `server/db.py`, `server/models.py`, `server/security.py`).
- Strict Content Security Policy (`script-src 'self'`, `style-src 'self'`), `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`/`CORP`, and `Cache-Control: no-store` on `/api/*`.
- Localhost CSRF validation (`Origin`, `Referer`, `Sec-Fetch-Site`), reverse-proxy forwarding header rejection in unauthenticated loopback mode, and placeholder token rejection (`503`).
- Per-IP sliding-window rate limiting on API calls and failed auth attempts (`429 Retry-After`), plus streaming request body size cap (`413`).
- Accessible dashboard modal for `GODMODE_TOKEN`, keyboard-navigable fleet cards, skip-to-content link, `aria-live` status banners, and zero-`innerHTML` DOM rendering in `frontend/static/app.js`.
- Comprehensive server and agent test suite (`tests/test_api.py`, `tests/test_agent.py`), `pyproject.toml`, `requirements-dev.txt`, `.dockerignore`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/ARCHITECTURE.md`.
- CI linting (`ruff`), static security analysis (`bandit`), dependency vulnerability auditing (`pip-audit`), and container health smoke check in `.github/workflows/tests.yml`.

### Changed
- SQLite lifecycle moved to explicit `db_session` context management (closing connections deterministically), `PRAGMA busy_timeout=10000`, `PRAGMA foreign_keys=ON`, bounded event/snapshot retention, and FastAPI `lifespan` WAL checkpointing.
- `/health` now verifies SQLite readiness (`{"status": "ok", "db": "ok"}` or `503` when unavailable).
- `agent/main.py` hardened with allowlisted read-only commands, `shutil.which` binary resolution, host ID sanitization, TLS verification controls, HTTP non-loopback token warning, backoff, and `SIGINT`/`SIGTERM` graceful shutdown.
- `Dockerfile` and `docker-compose.yml` hardened with upgraded `pip`, `HEALTHCHECK`, `--no-server-header --no-proxy-headers`, `read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, `tmpfs`, and resource limits.

## [1.0.0] - 2026-10-29

### Added
- Initial release of GODMODE Linux Digital Twin control plane, read-only Linux telemetry agent, SQLite persistence, responsive dark dashboard, Docker support, and GitHub Actions regression CI.
- Enforced `GODMODE_TOKEN` requirement for non-loopback clients (`3c0764e`).
