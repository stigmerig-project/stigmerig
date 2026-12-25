"""Layer-1 SQLite WAL connection and SHA-256 WORM audit ledger helpers."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import sqlite3
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

from stigmerig.conformance import GENESIS_HASH

ALLOWED_MMAP_SCHEMAS: frozenset[str] = frozenset({"main", "audit_db"})
_MMAP_PRAGMA_SQL: Dict[str, str] = {
    "main": "PRAGMA mmap_size = 268435456;",
    "audit_db": "PRAGMA audit_db.mmap_size = 268435456;",
}
_CACHE_PRAGMA_SQL: Dict[int, str] = {
    -64000: "PRAGMA cache_size = -64000;",
}
_SHA256_HEX_RE: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]{64}$")
_AUDIT_FIELDS: Tuple[str, ...] = (
    "timestamp",
    "task_id",
    "action",
    "agent",
    "status",
    "payload_hash",
    "previous_hash",
)


@dataclass(frozen=True)
class AuditEntryHeader:
    """Immutable header fields bound into a WORM audit_log entry hash."""

    timestamp: str
    task_id: str
    action: str
    agent: str
    status: str
    payload_hash: str
    previous_hash: str


def apply_mmap_pragma(
    conn: sqlite3.Connection,
    schema: str = "main",
    mmap_size: int = 268435456,
) -> None:
    """Apply memory-mapped I/O pragma for an allowed SQLite schema."""
    if schema not in ALLOWED_MMAP_SCHEMAS:
        raise ValueError(f"Unsupported SQLite schema for mmap pragma: {schema!r}")
    if int(mmap_size) != 268435456:
        raise ValueError(f"Unsupported mmap_size value: {mmap_size!r}")
    try:
        conn.execute(_MMAP_PRAGMA_SQL[schema])
    except sqlite3.OperationalError:
        return


def open_wal_sqlite(
    db_path: Path,
    *,
    mmap_size: int = 268435456,
    timeout: float = 5.0,
    isolation_level: Any = "",
    cache_size: int = -64000,
    temp_store: bool = True,
) -> sqlite3.Connection:
    """Open a SQLite connection configured with standard WAL durability pragmas."""
    conn = sqlite3.connect(str(db_path), timeout=timeout, isolation_level=isolation_level)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        if cache_size:
            pragma_cache = _CACHE_PRAGMA_SQL.get(int(cache_size))
            if pragma_cache is None:
                raise ValueError(f"Unsupported cache_size value: {cache_size!r}")
            conn.execute(pragma_cache)
        if temp_store:
            conn.execute("PRAGMA temp_store = MEMORY;")
        apply_mmap_pragma(conn, "main", mmap_size=mmap_size)
        return conn
    except BaseException:
        conn.close()
        raise


def compute_payload_hash(payload_utf8: bytes | str) -> str:
    """Return lowercase SHA-256 hex digest of an audit payload."""
    raw = payload_utf8.encode("utf-8") if isinstance(payload_utf8, str) else payload_utf8
    return hashlib.sha256(raw).hexdigest()


def compute_entry_hash(entry: AuditEntryHeader | Mapping[str, str] | Sequence[str]) -> str:
    """Compute canonical SHA-256 WORM entry hash matching conformance.py formula."""
    if isinstance(entry, AuditEntryHeader):
        parts = (
            entry.timestamp,
            entry.task_id,
            entry.action,
            entry.agent,
            entry.status,
            entry.payload_hash,
            entry.previous_hash,
        )
    elif isinstance(entry, Mapping):
        parts = tuple(str(entry[key]) for key in _AUDIT_FIELDS)
    else:
        if len(entry) != 7:
            raise ValueError(f"Expected 7 audit header fields, got {len(entry)}")
        parts = tuple(str(item) for item in entry)
    raw_header = ":".join(parts)
    return hashlib.sha256(raw_header.encode("utf-8")).hexdigest()


def latest_task_audit_hash(conn: sqlite3.Connection, task_id: str) -> Optional[str]:
    """Return the latest audit_log entry_hash for task_id, or None if missing."""
    try:
        row = conn.execute(
            "SELECT entry_hash FROM audit_log WHERE task_id = ? ORDER BY id DESC LIMIT 1",
            (task_id,),
        ).fetchone()
    except sqlite3.OperationalError:
        return None
    if row is None:
        return None
    val = row["entry_hash"] if isinstance(row, sqlite3.Row) else row[0]
    return str(val) if isinstance(val, str) and _SHA256_HEX_RE.match(val) else None


def _check_audit_row_link(row: sqlite3.Row, prev_hash: str) -> Optional[str]:
    """Validate one audit_log row link and return its entry_hash or raise ValueError."""
    if row["previous_hash"] != prev_hash:
        raise ValueError(f"Broken previous_hash chain at audit id={row['id']}")
    entry_hash = row["entry_hash"]
    if not isinstance(entry_hash, str) or not _SHA256_HEX_RE.match(entry_hash):
        raise ValueError(f"Malformed entry_hash at audit id={row['id']}")
    expected = compute_entry_hash(
        AuditEntryHeader(
            timestamp=str(row["timestamp"]),
            task_id=str(row["task_id"]),
            action=str(row["action"]),
            agent=str(row["agent"]),
            status=str(row["verification_status"]),
            payload_hash=str(row["payload_hash"]),
            previous_hash=prev_hash,
        )
    )
    if entry_hash != expected:
        raise ValueError(f"Entry hash mismatch at audit id={row['id']}")
    return entry_hash


def verify_audit_chain_conn(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Verify full SHA-256 WORM hash-chain integrity over an open audit connection."""
    conn.row_factory = sqlite3.Row
    tbl = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='audit_log'").fetchone()
    if not tbl or "VIRTUAL TABLE" in (tbl["sql"] or "").upper():
        return {"ok": False, "entries": 0, "message": "audit_log table missing or virtual"}
    prev_hash = GENESIS_HASH
    count = 0
    for idx, row in enumerate(conn.execute("SELECT * FROM audit_log ORDER BY id ASC"), 1):
        if int(row["id"]) != idx:
            return {"ok": False, "entries": count, "message": f"Non-contiguous audit id={row['id']} expected={idx}"}
        try:
            prev_hash = _check_audit_row_link(row, prev_hash) or prev_hash
        except ValueError as exc:
            return {"ok": False, "entries": count, "message": str(exc)}
        count += 1
    return {"ok": True, "entries": count, "last_hash": prev_hash, "message": f"Verified {count} audit entries"}


def load_rig_config_cached(rig: Any, loader: Any) -> Dict[str, Any]:
    """Load rig.json with mtime/size caching when persistent mode is enabled."""
    import os

    if not getattr(rig, "_persistent_mode", False):
        return loader(rig.rig_dir)
    try:
        st = os.stat(rig.rig_dir / "rig.json")
        fp = (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        fp = (0, 0)
    cached = getattr(rig, "_rig_config_cache", None)
    if cached is not None and cached[0] == fp:
        return cached[1]
    cfg = loader(rig.rig_dir)
    rig._rig_config_cache = (fp, cfg)
    return cfg


def get_persistent_queue_conn(rig: Any, log_fn: Any) -> sqlite3.Connection:
    """Return a cached WAL queue connection on rig, opening lazily if absent."""
    conn = getattr(rig, "_persistent_conn", None)
    if conn is None:
        conn = open_wal_sqlite(rig.queue_db_path, timeout=5.0)
        rig._persistent_conn = conn
    return conn


def reset_persistent_queue_conn(rig: Any, log_fn: Any) -> None:
    """Close and clear a persistent queue connection after a SQLite error."""
    conn = getattr(rig, "_persistent_conn", None)
    rig._persistent_conn = None
    if conn is not None:
        try:
            conn.close()
        except sqlite3.Error as exc:
            log_fn("db.queue_conn_reset_close", exc)


__all__ = [
    "ALLOWED_MMAP_SCHEMAS",
    "AuditEntryHeader",
    "GENESIS_HASH",
    "apply_mmap_pragma",
    "compute_entry_hash",
    "compute_payload_hash",
    "get_persistent_queue_conn",
    "latest_task_audit_hash",
    "load_rig_config_cached",
    "open_wal_sqlite",
    "reset_persistent_queue_conn",
    "verify_audit_chain_conn",
]
