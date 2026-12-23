# Security Policy

## Supported Versions

Security updates are applied to the active `main` branch.

| Version / Branch | Supported |
| ---------------- | --------- |
| `main` (1.1.x)   | Yes       |

## Security Architecture & Boundaries

GODMODE is designed as a **read-only** observability control plane and telemetry collector:

- **No remote shell or autonomous remediation:** Neither the server nor `agent/main.py` accepts or executes remote shell commands, service restarts, or host mutations.
- **Explicit command allowlist:** `agent/main.py` executes only read-only `systemctl list-units` and `docker ps` invocations with `shell=False`, resolved executables, `stdin=subprocess.DEVNULL`, sanitized environment variables, and strict timeouts.
- **Fail-closed authentication:**
  - Unauthenticated access is permitted **only** for direct, non-proxied loopback requests (`127.0.0.1` / `::1`) without proxy forwarding headers (`Forwarded`, `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Host`, `X-Forwarded-Proto`).
  - State-changing loopback requests without a token enforce `Origin`, `Referer`, and `Sec-Fetch-Site` CSRF checks.
  - Non-loopback clients always require a non-placeholder `GODMODE_TOKEN` verified via `secrets.compare_digest`.
- **Abuse & payload controls:**
  - Bounded in-memory sliding-window rate limits for API requests and failed authentication attempts (`429 Retry-After`).
  - Request body byte cap (`GODMODE_MAX_BODY_BYTES`, default 512 KiB) across both `Content-Length` and chunked transfer bodies (`413`).
  - Strict Pydantic schema validation on `host_id` (`^[a-zA-Z0-9_.-]+$`), numeric ranges, array bounds, and flat telemetry record fields (blocking nested object bombs and prototype-pollution keys).
- **Browser & transport hardening:**
  - Zero `innerHTML` usage in the frontend (`frontend/static/app.js`); strict `Content-Security-Policy` (`script-src 'self'; style-src 'self'`) with no `'unsafe-inline'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store` on `/api/*`.
  - Container runtime hardened with non-root user (`uid 10001`), `read_only: true`, `cap_drop: ALL`, `no-new-privileges:true`, and loopback port binding (`127.0.0.1:8383`).
- **Transport encryption warning:** HTTP with a static token is unencrypted. Always place remote agent traffic inside WireGuard, Tailscale, an SSH tunnel, or a TLS-terminating reverse proxy.

## Reporting a Vulnerability

Please report security vulnerabilities responsibly rather than opening a public issue:

1. Email **caintfukkwityaww@gmail.com** or open a GitHub Security Advisory on the repository if enabled.
2. Include steps to reproduce, affected endpoints or files, and potential impact.
3. Allow reasonable time for diagnosis and remediation before public disclosure.
