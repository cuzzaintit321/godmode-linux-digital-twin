import json
import subprocess
import threading

import httpx
import psutil
import pytest

from agent import main as agent_main


def test_sanitize_host_id():
    assert agent_main.sanitize_host_id("fedora box:01") == "fedora-box-01"
    assert agent_main.sanitize_host_id("///") == "unknown-host"
    assert len(agent_main.sanitize_host_id("a" * 150)) == 100


def test_validate_server_url():
    assert (
        agent_main.validate_server_url("https://twin.internal:8383/")
        == "https://twin.internal:8383"
    )
    with pytest.raises(ValueError):
        agent_main.validate_server_url("file:///etc/passwd")
    with pytest.raises(ValueError):
        agent_main.validate_server_url("http://")


def test_command_allowlist_and_timeouts(monkeypatch: pytest.MonkeyPatch):
    with pytest.raises(ValueError):
        agent_main.command("rm")

    monkeypatch.setattr(agent_main.shutil, "which", lambda binary, path=None: None)
    assert agent_main.command("docker") == ""

    monkeypatch.setattr(agent_main.shutil, "which", lambda binary, path=None: f"/usr/bin/{binary}")
    monkeypatch.setattr(agent_main.os.path, "isfile", lambda p: True)

    def _timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=3)

    monkeypatch.setattr(agent_main.subprocess, "run", _timeout)
    assert agent_main.command("systemctl") == ""


def test_gather_parses_collectors(monkeypatch: pytest.MonkeyPatch):
    def fake_command(name: str, timeout: int = 3) -> str:
        if name == "systemctl":
            return "ssh.service loaded active running OpenSSH Daemon\n"
        if name == "docker":
            return (
                json.dumps({"ID": "123", "Names": "web", "Image": "nginx", "State": "running"})
                + "\nnot-json\n"
            )
        return ""

    monkeypatch.setattr(agent_main, "command", fake_command)
    monkeypatch.setattr(agent_main.socket, "gethostname", lambda: "test host")
    monkeypatch.setattr(agent_main.psutil, "cpu_percent", lambda interval=0.2: 12.5)

    def _denied(*args, **kwargs):
        raise psutil.AccessDenied(pid=1)

    monkeypatch.setattr(agent_main.psutil, "net_connections", _denied)

    payload = agent_main.gather()
    assert payload["id"] == "test-host"
    assert payload["cpu"] == 12.5
    assert payload["services"] == [
        {"name": "ssh.service", "load": "loaded", "active": "active", "state": "running"}
    ]
    assert len(payload["containers"]) == 1
    assert payload["containers"][0]["name"] == "web"
    assert payload["connections"] == []


def test_run_agent_delivery_and_http_warning(monkeypatch: pytest.MonkeyPatch, caplog):
    seen_requests: list[tuple[str, str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(
            (
                str(request.url),
                request.headers.get("x-godmode-token", ""),
                json.loads(request.content.decode()),
            )
        )
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        agent_main,
        "gather",
        lambda: {
            "id": "mock-node",
            "hostname": "mock-node",
            "os": "Linux",
            "kernel": "6.8",
            "cpu": 5.0,
            "memory": 20.0,
            "disk": 30.0,
            "uptime": 100.0,
        },
    )

    with caplog.at_level("WARNING"):
        rc = agent_main.run_agent(
            server="http://192.168.1.50:8383",
            interval=5,
            once=True,
            token="secret-123",
            client_factory=lambda **kw: httpx.Client(transport=transport, **kw),
        )
    assert rc == 0
    assert len(seen_requests) == 1
    assert seen_requests[0][0] == "http://192.168.1.50:8383/api/report"
    assert seen_requests[0][1] == "secret-123"
    assert "unencrypted HTTP" in caplog.text


def test_run_agent_once_failure_and_stop_event(monkeypatch: pytest.MonkeyPatch):
    def fail_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"detail": "down"})

    transport = httpx.MockTransport(fail_handler)
    monkeypatch.setattr(agent_main, "gather", lambda: {"id": "mock-node"})

    rc = agent_main.run_agent(
        server="http://127.0.0.1:8383",
        interval=5,
        once=True,
        token="t",
        client_factory=lambda **kw: httpx.Client(transport=transport, **kw),
    )
    assert rc == 1

    stop = threading.Event()
    stop.set()
    rc_stopped = agent_main.run_agent(
        server="http://127.0.0.1:8383",
        interval=5,
        once=False,
        token="t",
        stop_event=stop,
        client_factory=lambda **kw: httpx.Client(transport=transport, **kw),
    )
    assert rc_stopped == 0


def test_parse_args_validation():
    args = agent_main.parse_args(
        ["--server", "https://localhost:8383/", "--interval", "10", "--once"]
    )
    assert args.server == "https://localhost:8383"
    assert args.interval == 10
    assert args.once is True

    with pytest.raises(SystemExit):
        agent_main.parse_args(["--interval", "1"])
    with pytest.raises(SystemExit):
        agent_main.parse_args(["--server", "ftp://example.com"])
