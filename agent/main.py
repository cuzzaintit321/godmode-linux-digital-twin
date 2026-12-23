"""Read-only collector. No remote shell, escalation, or host changes."""

import argparse
import json
import logging
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import threading
import time
from urllib.parse import urlsplit

import httpx
import psutil

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
ALLOWED_COMMANDS: dict[str, tuple[str, list[str]]] = {
    "systemctl": (
        "systemctl",
        ["list-units", "--type=service", "--all", "--no-pager", "--no-legend", "--plain"],
    ),
    "docker": (
        "docker",
        ["ps", "-a", "--format", "{{json .}}"],
    ),
}

logger = logging.getLogger("godmode.agent")


def sanitize_host_id(raw_id: str) -> str:
    """Normalize a host identifier to match server ^[a-zA-Z0-9_.-]+$ rules."""
    cleaned = re.sub(r"[^a-zA-Z0-9_.-]+", "-", raw_id.strip()).strip("-")
    if not cleaned:
        return "unknown-host"
    return cleaned[:100]


def validate_server_url(raw_url: str) -> str:
    """Ensure the configured control-plane server uses http or https with a valid host."""
    url = raw_url.strip().rstrip("/")
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Server URL must use http:// or https:// and include a valid host")
    return url


def command(name: str, timeout: int = 3) -> str:
    """Run an allowlisted read-only diagnostic command without a shell."""
    spec = ALLOWED_COMMANDS.get(name)
    if spec is None:
        raise ValueError(f"Unsupported command: {name}")
    binary, args = spec
    search_path = os.environ.get("PATH") or SAFE_PATH
    executable = shutil.which(binary, path=search_path)
    if not executable or not os.path.isfile(executable):
        return ""
    safe_env = {"PATH": search_path, "LANG": "C", "LC_ALL": "C"}
    try:
        proc = subprocess.run(
            [executable, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
            stdin=subprocess.DEVNULL,
            env=safe_env,
        )
        return proc.stdout if proc.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _collect_processes() -> list[dict[str, object]]:
    processes: list[dict[str, object]] = []
    for proc in psutil.process_iter(
        ["pid", "name", "username", "cpu_percent", "memory_percent", "status"]
    ):
        try:
            fields = (
                "pid",
                "name",
                "username",
                "cpu_percent",
                "memory_percent",
                "status",
            )
            processes.append({key: proc.info.get(key) for key in fields})
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return sorted(processes, key=lambda item: item.get("memory_percent") or 0, reverse=True)[:15]


def _collect_services() -> list[dict[str, str]]:
    services: list[dict[str, str]] = []
    raw = command("systemctl")
    for line in raw.splitlines()[:50]:
        parts = line.strip().split(None, 4)
        if len(parts) >= 4:
            services.append(
                {
                    "name": parts[0],
                    "load": parts[1],
                    "active": parts[2],
                    "state": parts[3],
                }
            )
    return services


def _collect_containers() -> list[dict[str, object]]:
    containers: list[dict[str, object]] = []
    raw = command("docker")
    for line in raw.splitlines()[:70]:
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, dict):
            continue
        containers.append(
            {
                "id": parsed.get("ID"),
                "name": parsed.get("Names"),
                "image": parsed.get("Image"),
                "state": parsed.get("State", "unknown"),
                "status": parsed.get("Status"),
                "ports": parsed.get("Ports"),
            }
        )
    return containers


def _collect_interfaces() -> list[dict[str, object]]:
    interfaces: list[dict[str, object]] = []
    try:
        addrs_map = psutil.net_if_addrs()
    except OSError:
        return interfaces
    for name, addrs in addrs_map.items():
        ips = [addr.address for addr in addrs if addr.family in (socket.AF_INET, socket.AF_INET6)]
        interfaces.append({"name": name, "addresses": ips[:5]})
    return interfaces[:40]


def _collect_disks() -> list[dict[str, object]]:
    disks: list[dict[str, object]] = []
    try:
        partitions = psutil.disk_partitions(all=False)
    except OSError:
        return disks
    for part in partitions:
        try:
            usage = psutil.disk_usage(part.mountpoint)
            disks.append(
                {
                    "mount": part.mountpoint,
                    "device": part.device,
                    "fstype": part.fstype,
                    "percent": usage.percent,
                    "total": usage.total,
                    "used": usage.used,
                }
            )
        except (OSError, PermissionError):
            continue
    return disks[:30]


def _collect_connections() -> list[dict[str, object]]:
    conns: list[dict[str, object]] = []
    try:
        for conn in psutil.net_connections(kind="inet"):
            if conn.status == "LISTEN" and conn.laddr:
                conns.append(
                    {
                        "local": f"{conn.laddr.ip}:{conn.laddr.port}",
                        "pid": conn.pid,
                        "status": "LISTEN",
                    }
                )
    except (OSError, psutil.AccessDenied):
        return conns
    return conns[:50]


def gather() -> dict[str, object]:
    """Collect read-only Linux host telemetry suitable for POST /api/report."""
    hostname = socket.gethostname() or "unknown-host"
    raw_id = os.getenv("GODMODE_HOST_ID") or hostname
    return {
        "id": sanitize_host_id(raw_id),
        "hostname": hostname[:120],
        "os": platform.platform()[:240],
        "kernel": platform.release()[:180],
        "cpu": psutil.cpu_percent(interval=0.2),
        "memory": psutil.virtual_memory().percent,
        "disk": psutil.disk_usage("/").percent,
        "uptime": max(0.0, time.time() - psutil.boot_time()),
        "processes": _collect_processes(),
        "services": _collect_services(),
        "containers": _collect_containers(),
        "interfaces": _collect_interfaces(),
        "connections": _collect_connections(),
        "disks": _collect_disks(),
        "load": list(os.getloadavg()) if hasattr(os, "getloadavg") else [],
    }


def deliver_once(client: httpx.Client, server_url: str, token: str) -> None:
    """Gather telemetry and transmit a single report to the control plane."""
    payload = gather()
    headers = {"x-godmode-token": token} if token else {}
    response = client.post(f"{server_url}/api/report", json=payload, headers=headers)
    response.raise_for_status()


def run_agent(
    *,
    server: str,
    interval: int,
    once: bool,
    token: str,
    ca_bundle: str | None = None,
    stop_event: threading.Event | None = None,
    client_factory=httpx.Client,
) -> int:
    """Run the telemetry delivery loop until --once finishes or stop_event triggers."""
    server_url = validate_server_url(server)
    parsed = urlsplit(server_url)
    if token and parsed.scheme == "http" and (parsed.hostname or "").lower() not in LOOPBACK_HOSTS:
        logger.warning(
            "Sending GODMODE_TOKEN over unencrypted HTTP to %s; use HTTPS, SSH tunnel, or VPN.",
            parsed.hostname,
        )

    event = stop_event or threading.Event()
    verify: str | bool = ca_bundle if ca_bundle else True
    consecutive_failures = 0

    with client_factory(timeout=10.0, verify=verify) as client:
        while not event.is_set():
            try:
                deliver_once(client, server_url, token)
                consecutive_failures = 0
                logger.info("Report delivered to %s", server_url)
            except (httpx.HTTPError, OSError, RuntimeError, ValueError) as exc:
                consecutive_failures += 1
                logger.warning("Agent delivery error: %s", exc)

            if once:
                return 0 if consecutive_failures == 0 else 1

            delay = (
                interval
                if consecutive_failures == 0
                else min(60, interval * (2 ** min(consecutive_failures - 1, 3)))
            )
            event.wait(timeout=delay)

    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the read-only GODMODE telemetry agent."""
    parser = argparse.ArgumentParser(description="GODMODE read-only Linux telemetry agent")
    parser.add_argument(
        "--server",
        default=os.getenv("GODMODE_SERVER", "http://127.0.0.1:8383"),
        help="Control-plane base URL (default: http://127.0.0.1:8383)",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=5,
        help="Collection interval in seconds (2-3600, default: 5)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Deliver one telemetry sample and exit",
    )
    args = parser.parse_args(argv)
    if not 2 <= args.interval <= 3600:
        parser.error("interval must be between 2 and 3600 seconds")
    try:
        args.server = validate_server_url(args.server)
    except ValueError as exc:
        parser.error(str(exc))
    return args


def main(argv: list[str] | None = None) -> int:
    """Entrypoint for the GODMODE telemetry agent."""
    logging.basicConfig(
        level=getattr(logging, os.getenv("GODMODE_LOG_LEVEL", "INFO").upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    args = parse_args(argv)
    stop_event = threading.Event()

    def _handle_signal(_signum: int, _frame: object) -> None:
        logger.info("Shutdown signal received, stopping agent")
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    token = os.getenv("GODMODE_TOKEN", "")
    ca_bundle = os.getenv("GODMODE_CA_BUNDLE") or None
    return run_agent(
        server=args.server,
        interval=args.interval,
        once=args.once,
        token=token,
        ca_bundle=ca_bundle,
        stop_event=stop_event,
    )


if __name__ == "__main__":
    raise SystemExit(main())
