import os
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


def test_report_and_events():
    with tempfile.TemporaryDirectory() as d:
        os.environ["GODMODE_DB"] = d + "/test.sqlite"
        os.environ["GODMODE_TOKEN"] = "testtoken"
        from server.main import app

        client = TestClient(app)
        payload = {
            "id": "test-linux",
            "hostname": "test-linux",
            "os": "Fedora",
            "kernel": "7.2",
            "cpu": 15,
            "memory": 25,
            "disk": 30,
            "uptime": 3600,
            "containers": [{"name": "web", "state": "running"}],
        }
        assert client.get("/health").status_code == 200
        assert client.get("/api/overview").status_code == 401
        auth = {"x-godmode-token": "testtoken"}
        assert client.post("/api/report", json=payload, headers=auth).status_code == 200
        payload["cpu"] = 95
        payload["containers"][0]["state"] = "exited"
        assert client.post("/api/report", json=payload, headers=auth).status_code == 200
        r = client.get("/api/overview", headers=auth).json()
        assert len(r["hosts"]) == 1
        assert len(r["events"]) == 3
        assert client.get("/api/history/test-linux", headers=auth).status_code == 200
        assert client.get("/api/diagnostics/test-linux", headers=auth).json()["findings"]
        assert client.post("/api/snapshots/test-linux", headers=auth).status_code == 200
        assert len(client.get("/api/snapshots/test-linux", headers=auth).json()) == 1


def test_network_requires_token(monkeypatch):
    from server import main

    monkeypatch.setattr(main, "TOKEN", "")
    monkeypatch.setenv("GODMODE_ALLOW_UNAUTH_LAN", "1")
    assert TestClient(main.app).get("/api/overview").status_code == 403


@pytest.fixture
def isolated_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from server import main
    from server.security import SlidingWindowLimiter

    db_file = tmp_path / "godmode.sqlite"
    monkeypatch.setattr(main, "DB", db_file)
    monkeypatch.setattr(main, "TOKEN", "super-secret-token")
    monkeypatch.setattr(main, "STALE_SECONDS", 45)
    monkeypatch.setattr(main, "SAMPLE_RETENTION", 1440)
    monkeypatch.setattr(main, "EVENT_RETENTION", 5000)
    monkeypatch.setattr(main, "SNAPSHOT_RETENTION", 100)
    monkeypatch.setattr(main, "MAX_BODY_BYTES", 524288)
    monkeypatch.setattr(
        main, "API_LIMITER", SlidingWindowLimiter(max_requests=120, window_seconds=60)
    )
    monkeypatch.setattr(
        main, "AUTH_FAIL_LIMITER", SlidingWindowLimiter(max_requests=20, window_seconds=60)
    )
    main.initialize()
    return main


def _sample_report(host_id: str = "node-01", **overrides) -> dict:
    payload = {
        "id": host_id,
        "hostname": host_id,
        "os": "Ubuntu 24.04",
        "kernel": "6.8.0",
        "cpu": 22.5,
        "memory": 48.0,
        "disk": 55.0,
        "uptime": 7200,
        "processes": [{"pid": 1, "name": "systemd", "cpu_percent": 0.1, "memory_percent": 0.2}],
        "services": [
            {"name": "ssh.service", "load": "loaded", "active": "active", "state": "running"}
        ],
        "containers": [{"id": "abc", "name": "api", "state": "running"}],
        "interfaces": [{"name": "eth0", "addresses": ["192.168.1.10"]}],
        "connections": [{"local": "127.0.0.1:8383", "pid": 100, "status": "LISTEN"}],
        "disks": [{"mount": "/", "device": "/dev/sda1", "fstype": "ext4", "percent": 55.0}],
        "load": [0.4, 0.3, 0.2],
    }
    payload.update(overrides)
    return payload


def test_frontend_and_security_headers(isolated_app):
    with TestClient(isolated_app.app) as client:
        html_resp = client.get("/")
        assert html_resp.status_code == 200
        csp = html_resp.headers["content-security-policy"]
        assert "script-src 'self'" in csp
        assert "style-src 'self'" in csp
        assert "'unsafe-inline'" not in csp
        assert html_resp.headers["x-content-type-options"] == "nosniff"
        assert html_resp.headers["x-frame-options"] == "DENY"
        assert html_resp.headers["referrer-policy"] == "no-referrer"
        assert "<script>" not in html_resp.text
        assert "<style>" not in html_resp.text

        css_resp = client.get("/static/styles.css")
        assert css_resp.status_code == 200
        js_resp = client.get("/static/app.js")
        assert js_resp.status_code == 200
        assert "innerHTML" not in js_resp.text

        api_resp = client.get("/api/overview", headers={"x-godmode-token": "super-secret-token"})
        assert api_resp.status_code == 200
        assert api_resp.headers["cache-control"] == "no-store"
        assert "default-src 'none'" in api_resp.headers["content-security-policy"]


def test_placeholder_token_rejected(isolated_app, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(isolated_app, "TOKEN", "REPLACE_WITH_RANDOM_TOKEN")
    client = TestClient(isolated_app.app)
    resp = client.get("/api/overview", headers={"x-godmode-token": "REPLACE_WITH_RANDOM_TOKEN"})
    assert resp.status_code == 503


def test_loopback_proxy_headers_and_csrf_protection(isolated_app, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(isolated_app, "TOKEN", "")
    loopback_client = TestClient(
        isolated_app.app,
        base_url="http://127.0.0.1:8383",
        client=("127.0.0.1", 54321),
    )

    assert loopback_client.get("/api/overview").status_code == 200

    # Reverse proxy forwarding headers must not bypass network token requirement
    assert (
        loopback_client.get("/api/overview", headers={"X-Forwarded-For": "203.0.113.5"}).status_code
        == 403
    )
    assert (
        loopback_client.get("/api/overview", headers={"Forwarded": "for=203.0.113.5"}).status_code
        == 403
    )

    # Cross-origin / cross-site unsafe requests on loopback must be blocked
    assert (
        loopback_client.post(
            "/api/report",
            json=_sample_report(),
            headers={"Origin": "https://evil.example"},
        ).status_code
        == 403
    )
    for origin in ("http://127.0.0.1:9999", "https://127.0.0.1:8383"):
        assert (
            loopback_client.post(
                "/api/report",
                json=_sample_report(),
                headers={"Origin": origin},
            ).status_code
            == 403
        )
    assert (
        loopback_client.post(
            "/api/snapshots/node-01",
            headers={"Sec-Fetch-Site": "cross-site"},
        ).status_code
        == 403
    )
    assert (
        loopback_client.post(
            "/api/report",
            json=_sample_report(),
            headers={"Referer": "http://127.0.0.1:9999/dashboard"},
        ).status_code
        == 403
    )

    # Same-origin loopback POST succeeds
    assert (
        loopback_client.post(
            "/api/report",
            json=_sample_report(),
            headers={"Origin": "http://127.0.0.1:8383", "Sec-Fetch-Site": "same-origin"},
        ).status_code
        == 200
    )


def test_auth_failure_rate_limit_and_api_rate_limit(isolated_app, monkeypatch: pytest.MonkeyPatch):
    from server.security import SlidingWindowLimiter

    monkeypatch.setattr(
        isolated_app, "AUTH_FAIL_LIMITER", SlidingWindowLimiter(max_requests=3, window_seconds=60)
    )
    client = TestClient(isolated_app.app)

    for _ in range(3):
        assert client.get("/api/overview", headers={"x-godmode-token": "wrong"}).status_code == 401
    blocked = client.get("/api/overview", headers={"x-godmode-token": "wrong"})
    assert blocked.status_code == 429
    assert int(blocked.headers["retry-after"]) >= 1

    monkeypatch.setattr(
        isolated_app, "AUTH_FAIL_LIMITER", SlidingWindowLimiter(max_requests=20, window_seconds=60)
    )
    monkeypatch.setattr(
        isolated_app, "API_LIMITER", SlidingWindowLimiter(max_requests=2, window_seconds=60)
    )
    auth = {"x-godmode-token": "super-secret-token"}
    assert client.get("/api/overview", headers=auth).status_code == 200
    assert client.get("/api/overview", headers=auth).status_code == 200
    assert client.get("/api/overview", headers=auth).status_code == 429


def test_input_validation_and_payload_limits(isolated_app, monkeypatch: pytest.MonkeyPatch):
    client = TestClient(isolated_app.app)
    auth = {"x-godmode-token": "super-secret-token"}

    # Invalid host_id path parameter
    assert client.get("/api/history/bad;host", headers=auth).status_code == 422
    assert client.post("/api/snapshots/bad$id", headers=auth).status_code == 422
    assert client.get("/api/diagnostics/bad host", headers=auth).status_code == 422

    # History hours bounds
    assert client.get("/api/history/node-01?hours=0", headers=auth).status_code == 422
    assert client.get("/api/history/node-01?hours=169", headers=auth).status_code == 422

    # Nested objects & prototype-pollution keys rejected
    bad_nested = _sample_report(processes=[{"pid": 1, "extra": {"deep": True}}])
    assert client.post("/api/report", json=bad_nested, headers=auth).status_code == 422

    bad_key = _sample_report(processes=[{"__proto__": "x"}])
    assert client.post("/api/report", json=bad_key, headers=auth).status_code == 422

    # Oversized body limit via Content-Length and streaming body
    monkeypatch.setattr(isolated_app, "MAX_BODY_BYTES", 512)
    oversized = _sample_report(os="Linux " * 200)
    assert client.post("/api/report", json=oversized, headers=auth).status_code == 413

    def _chunk_stream():
        yield b'{"id":"x","os":"' + b"A" * 600 + b'"}'

    assert (
        client.post(
            "/api/report",
            content=_chunk_stream(),
            headers={**auth, "content-type": "application/json"},
        ).status_code
        == 413
    )
    assert (
        client.post(
            "/api/report",
            content=b"{}",
            headers={**auth, "content-length": "not-an-int"},
        ).status_code
        == 400
    )


def test_diagnostics_snapshots_and_retention(isolated_app, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(isolated_app, "SAMPLE_RETENTION", 3)
    monkeypatch.setattr(isolated_app, "EVENT_RETENTION", 4)
    monkeypatch.setattr(isolated_app, "SNAPSHOT_RETENTION", 2)

    client = TestClient(isolated_app.app)
    auth = {"x-godmode-token": "super-secret-token"}

    # Unknown host 404s
    assert client.post("/api/snapshots/missing-host", headers=auth).status_code == 404
    assert client.get("/api/diagnostics/missing-host", headers=auth).status_code == 404

    # Elevated warning + non-running container
    assert (
        client.post(
            "/api/report",
            json=_sample_report(
                "srv-1",
                cpu=78.0,
                memory=92.0,
                disk=80.0,
                containers=[{"name": "db", "state": "paused"}],
            ),
            headers=auth,
        ).status_code
        == 200
    )
    diag = client.get("/api/diagnostics/srv-1", headers=auth).json()
    titles = {item["title"]: item["severity"] for item in diag["findings"]}
    assert titles["Elevated CPU"] == "warning"
    assert titles["High Memory"] == "critical"
    assert titles["Elevated Root disk"] == "warning"
    assert titles["Container not running"] == "warning"

    # Submit additional reports to verify sample retention pruning
    for cpu in (10.0, 20.0, 30.0, 40.0):
        assert (
            client.post(
                "/api/report",
                json=_sample_report("srv-1", cpu=cpu, memory=20.0, disk=30.0),
                headers=auth,
            ).status_code
            == 200
        )

    history = client.get("/api/history/srv-1?hours=1", headers=auth).json()
    assert len(history) == 3
    assert [row["cpu"] for row in history] == [20.0, 30.0, 40.0]

    # Snapshots pruning
    for _ in range(3):
        assert client.post("/api/snapshots/srv-1", headers=auth).status_code == 200
    snaps = client.get("/api/snapshots/srv-1", headers=auth).json()
    assert len(snaps) == 2

    # Stale heartbeat check
    monkeypatch.setattr(isolated_app, "STALE_SECONDS", -1)
    stale_diag = client.get("/api/diagnostics/srv-1", headers=auth).json()
    assert any(item["title"] == "Telemetry offline" for item in stale_diag["findings"])


def test_health_degraded_and_generic_error_handler(
    isolated_app, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    client = TestClient(isolated_app.app, raise_server_exceptions=False)
    assert client.get("/health").json() == {"status": "ok", "db": "ok"}

    blocker_file = tmp_path / "not_a_dir"
    blocker_file.write_text("x", encoding="utf-8")
    monkeypatch.setattr(isolated_app, "DB", blocker_file / "bad.sqlite")

    degraded = client.get("/health")
    assert degraded.status_code == 503
    assert degraded.json() == {"status": "degraded", "db": "unavailable"}

    auth = {"x-godmode-token": "super-secret-token"}
    err = client.get("/api/overview", headers=auth)
    assert err.status_code == 500
    assert err.json() == {"detail": "Internal server error"}
