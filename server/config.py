"""Configuration utilities and bounded defaults for the GODMODE control plane."""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]
PLACEHOLDER_TOKEN = "REPLACE_WITH_RANDOM_TOKEN"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def get_int_env(name: str, default: int, *, minimum: int, maximum: int) -> int:
    """Read an integer environment variable clamped to safe operational bounds."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        return default
    return max(minimum, min(maximum, value))


def get_bool_env(name: str, default: bool = False) -> bool:
    """Read a boolean environment variable."""
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    return default


def default_db_path() -> Path:
    """Return the configured SQLite database path."""
    return Path(os.environ.get("GODMODE_DB", str(BASE_DIR / "data" / "godmode.sqlite")))
