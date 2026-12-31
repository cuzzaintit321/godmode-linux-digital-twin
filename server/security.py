"""Authentication, CSRF protection, rate limiting, and HTTP security middleware."""

import json
import secrets
import threading
import time
from collections import deque
from urllib.parse import urlsplit

from fastapi import HTTPException, Request

from server.config import LOOPBACK_HOSTS, PLACEHOLDER_TOKEN

PROXY_HEADERS = (
    "forwarded",
    "x-forwarded-for",
    "x-real-ip",
    "x-forwarded-host",
    "x-forwarded-proto",
)
UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

DASHBOARD_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)
API_CSP = "default-src 'none'; frame-ancestors 'none'"
DOCS_CSP = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
    "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
    "img-src 'self' data: https://fastapi.tiangolo.com; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


class _PayloadTooLarge(Exception):
    """Internal signal raised when a streaming request exceeds the byte limit."""


class SlidingWindowLimiter:
    """Thread-safe bounded per-key sliding-window rate limiter."""

    def __init__(
        self,
        *,
        max_requests: int,
        window_seconds: int = 60,
        max_keys: int = 10_000,
    ) -> None:
        self.max_requests = max(1, max_requests)
        self.window_seconds = max(1, window_seconds)
        self.max_keys = max(100, max_keys)
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def _prune(self, bucket: deque[float], now: float) -> None:
        cutoff = now - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def _evict_if_full(self) -> None:
        if len(self._buckets) < self.max_keys:
            return
        oldest_key = next(iter(self._buckets), None)
        if oldest_key is not None:
            self._buckets.pop(oldest_key, None)

    def check_blocked(self, key: str) -> int | None:
        """Return Retry-After seconds if key is already at or above limit, else None."""
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.get(key)
            if not bucket:
                return None
            self._prune(bucket, now)
            if not bucket:
                self._buckets.pop(key, None)
                return None
            if len(bucket) >= self.max_requests:
                return max(1, int(self.window_seconds - (now - bucket[0])) + 1)
            return None

    def record(self, key: str) -> tuple[bool, int]:
        """Record an event for key; return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                self._evict_if_full()
                bucket = deque()
                self._buckets[key] = bucket
            self._prune(bucket, now)
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (now - bucket[0])) + 1)
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self, key: str) -> None:
        """Clear recorded events for key."""
        with self._lock:
            self._buckets.pop(key, None)


def extract_client_ip(request: Request) -> str:
    """Return direct peer IP without trusting spoofable forwarding headers."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _parse_host_header(raw_host: str) -> str | None:
    if not raw_host:
        return None
    try:
        parsed = urlsplit(f"http://{raw_host.strip()}")
    except ValueError:
        return None
    return parsed.hostname.lower() if parsed.hostname else None


def _url_origin(raw_url: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlsplit(raw_url.strip())
        scheme = parsed.scheme.lower()
        hostname = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return None
    if (
        scheme not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    return scheme, hostname, port if port is not None else (443 if scheme == "https" else 80)


def validate_loopback_csrf(request: Request) -> None:
    """Block cross-origin state changes when running in unauthenticated loopback mode."""
    if request.method.upper() not in UNSAFE_METHODS:
        return

    sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
    if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
        raise HTTPException(status_code=403, detail="Cross-site request blocked")

    origin = request.headers.get("origin", "").strip()
    if origin:
        try:
            parsed_origin = urlsplit(origin)
        except ValueError:
            parsed_origin = None
        if (
            parsed_origin is None
            or parsed_origin.path not in {"", "/"}
            or parsed_origin.query
            or parsed_origin.fragment
            or _url_origin(origin) != _url_origin(str(request.url))
        ):
            raise HTTPException(status_code=403, detail="Cross-origin request blocked")
        return

    referer = request.headers.get("referer", "").strip()
    if referer and _url_origin(referer) != _url_origin(str(request.url)):
        raise HTTPException(status_code=403, detail="Cross-origin referer blocked")


def validate_request_auth(
    request: Request,
    *,
    configured_token: str,
    auth_fail_limiter: SlidingWindowLimiter,
    api_limiter: SlidingWindowLimiter,
) -> None:
    """Enforce token authentication, loopback restriction, CSRF checks, and rate limits."""
    client_ip = extract_client_ip(request)

    allowed, retry_after = api_limiter.record(client_ip)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )

    if configured_token == PLACEHOLDER_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="Configure GODMODE_TOKEN with a random secret before serving requests",
        )

    if not configured_token:
        has_proxy_headers = any(header in request.headers for header in PROXY_HEADERS)
        host_header = _parse_host_header(request.headers.get("host", ""))
        url_host = (request.url.hostname or "").lower()
        is_direct_loopback = (
            not has_proxy_headers
            and client_ip in LOOPBACK_HOSTS
            and url_host in LOOPBACK_HOSTS
            and (host_header is None or host_header in LOOPBACK_HOSTS)
        )
        if not is_direct_loopback:
            raise HTTPException(status_code=403, detail="Set GODMODE_TOKEN for network access")
        validate_loopback_csrf(request)
        return

    blocked_for = auth_fail_limiter.check_blocked(client_ip)
    if blocked_for is not None:
        raise HTTPException(
            status_code=429,
            detail="Too many failed authentication attempts",
            headers={"Retry-After": str(blocked_for)},
        )

    provided = request.headers.get("x-godmode-token", "")
    if not secrets.compare_digest(provided.encode("utf-8"), configured_token.encode("utf-8")):
        auth_fail_limiter.record(client_ip)
        raise HTTPException(status_code=401, detail="Invalid token")

    auth_fail_limiter.reset(client_ip)


class SecurityHeadersMiddleware:
    """ASGI middleware injecting defensive HTTP response headers and strict CSP."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")

        async def send_with_headers(message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {name.lower() for name, _ in headers}

                def add_header(name: str, value: str) -> None:
                    key = name.lower().encode("latin-1")
                    if key not in existing:
                        headers.append((key, value.encode("latin-1")))
                        existing.add(key)

                add_header("x-content-type-options", "nosniff")
                add_header("x-frame-options", "DENY")
                add_header("referrer-policy", "no-referrer")
                add_header(
                    "permissions-policy",
                    "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
                )
                add_header("cross-origin-opener-policy", "same-origin")
                add_header("cross-origin-resource-policy", "same-origin")

                if path.startswith("/api/"):
                    add_header("cache-control", "no-store")
                    add_header("content-security-policy", API_CSP)
                elif path in {"/docs", "/redoc"}:
                    add_header("content-security-policy", DOCS_CSP)
                else:
                    add_header("content-security-policy", DASHBOARD_CSP)

                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)


class RequestSizeLimitMiddleware:
    """ASGI middleware enforcing a hard cap on HTTP request body sizes."""

    def __init__(self, app, *, max_bytes_getter) -> None:
        self.app = app
        self.max_bytes_getter = max_bytes_getter

    async def _send_json_error(self, send, status_code: int, detail: str) -> None:
        body = json.dumps({"detail": detail}).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("latin-1")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        max_bytes = int(self.max_bytes_getter())
        raw_headers = {k.lower(): v for k, v in scope.get("headers", [])}
        if b"content-length" in raw_headers:
            try:
                content_length = int(raw_headers[b"content-length"].decode("latin-1"))
            except ValueError:
                await self._send_json_error(send, 400, "Invalid Content-Length header")
                return
            if content_length < 0:
                await self._send_json_error(send, 400, "Invalid Content-Length header")
                return
            if content_length > max_bytes:
                await self._send_json_error(send, 413, "Request payload too large")
                return

        received = 0
        limit_exceeded = False
        response_started = False
        override_sent = False

        async def guarded_receive():
            nonlocal received, limit_exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > max_bytes:
                    limit_exceeded = True
                    raise _PayloadTooLarge()
            return message

        async def tracked_send(message):
            nonlocal response_started, override_sent
            if limit_exceeded:
                if not override_sent:
                    override_sent = True
                    response_started = True
                    await self._send_json_error(send, 413, "Request payload too large")
                return
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, guarded_receive, tracked_send)
        except _PayloadTooLarge:
            if not response_started:
                await self._send_json_error(send, 413, "Request payload too large")
