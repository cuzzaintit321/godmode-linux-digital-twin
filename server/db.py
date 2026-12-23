"""SQLite connection management, schema initialization, and retention helpers."""

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

_INIT_LOCK = threading.Lock()
_INITIALIZED_PATHS: set[Path] = set()

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS hosts(
    id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    os TEXT NOT NULL,
    kernel TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    last_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS samples(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    at REAL NOT NULL,
    cpu REAL NOT NULL,
    memory REAL NOT NULL,
    disk REAL NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_samples_host_time ON samples(host_id, at DESC);
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    at REAL NOT NULL,
    level TEXT NOT NULL,
    category TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(at DESC);
CREATE INDEX IF NOT EXISTS idx_events_host_time ON events(host_id, at DESC);
CREATE TABLE IF NOT EXISTS snapshots(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    at REAL NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_host_time ON snapshots(host_id, at DESC);
"""


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout = 10000")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def initialize_db(db_path: Path) -> None:
    """Create database directory, tables, indexes, and configure WAL mode."""
    resolved = db_path.resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    with _INIT_LOCK:
        conn = _connect(resolved)
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.executescript(SCHEMA_SQL)
            conn.commit()
            _INITIALIZED_PATHS.add(resolved)
        finally:
            conn.close()


def ensure_initialized(db_path: Path) -> None:
    """Ensure schema exists for the target database path."""
    resolved = db_path.resolve()
    if resolved not in _INITIALIZED_PATHS or not resolved.exists():
        initialize_db(resolved)


@contextmanager
def db_session(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Yield a transactional SQLite connection and always close it on exit."""
    ensure_initialized(db_path)
    conn = _connect(db_path.resolve())
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def check_db_health(db_path: Path) -> bool:
    """Verify the SQLite database is reachable and responsive."""
    try:
        with db_session(db_path) as conn:
            row = conn.execute("SELECT 1").fetchone()
            return row is not None and row[0] == 1
    except (sqlite3.Error, OSError):
        return False


def checkpoint_db(db_path: Path) -> None:
    """Run a passive WAL checkpoint during clean shutdown."""
    resolved = db_path.resolve()
    if not resolved.exists():
        return
    conn = _connect(resolved)
    try:
        conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
    except sqlite3.Error:
        pass
    finally:
        conn.close()
