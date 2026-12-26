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


RECEIPT_PREIMAGE_PREFIX: bytes = b"STIGMERIG-RECEIPT-V1\x00"


class NativeRequiredError(RuntimeError):
    """Raised when an operation requires the native _stigmerig_rust extension."""

    def __init__(self, code: str = "ED25519_NATIVE_REQUIRED", message: str = "") -> None:
        super().__init__(message or f"Native extension required: {code}")
        self.code = code


def _load_rust_receipt_module() -> Any:
    """Return _stigmerig_rust module when Ed25519 receipt exports exist, else None."""
    try:
        from stigmerig import _stigmerig_rust as rust_mod  # type: ignore[import-not-found]
    except ImportError:
        return None
    if hasattr(rust_mod, "sign_receipt_json") and hasattr(rust_mod, "verify_receipt_json"):
        return rust_mod
    return None


def _has_forbidden_receipt_value(payload: Any) -> bool:
    """Reject non-object payloads or values other than str/int (no floats, bools, lists, dicts)."""
    if not isinstance(payload, Mapping):
        return True
    for val in payload.values():
        if isinstance(val, bool) or not isinstance(val, (str, int)):
            return True
    return False


def _compute_merkle_root_from_hashes(hashes: Sequence[str]) -> str:
    if not hashes:
        return GENESIS_HASH
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            raw = f"{level[idx]}:{level[idx + 1]}".encode("utf-8")
            next_level.append(hashlib.sha256(raw).hexdigest())
        level = next_level
    return level[0]


def load_trusted_receipt_keys(rig_dir: Path) -> Dict[str, str]:
    """Load receipts.trusted_public_keys from <rig_dir>/rig.json using safe non-link reads."""
    from stigmerig.safe_io import read_regular_nonlink_json

    rig_json = Path(rig_dir) / "rig.json"
    if not rig_json.is_file():
        return {}
    data = read_regular_nonlink_json(rig_json, stop_root=Path(rig_dir).parent)
    rcpt_cfg = data.get("receipts")
    if not isinstance(rcpt_cfg, Mapping):
        return {}
    raw_keys = rcpt_cfg.get("trusted_public_keys")
    if not isinstance(raw_keys, Mapping):
        return {}
    return {str(k): str(v) for k, v in raw_keys.items() if isinstance(k, str) and isinstance(v, str)}


def _read_audit_entry_for_receipt(rig_dir: Path, entry_id: int) -> Dict[str, Any]:
    """Fetch a single audit_log row and Merkle root read-only without mutating audit.db."""
    from stigmerig.db_helpers import open_sqlite_readonly

    audit_db = Path(rig_dir) / "audit.db"
    conn = open_sqlite_readonly(audit_db, rig_dir=Path(rig_dir))
    try:
        rows = conn.execute("SELECT id, timestamp, task_id, action, agent, verification_status, entry_hash FROM audit_log ORDER BY id ASC").fetchall()
    finally:
        conn.close()
    target = next((r for r in rows if int(r["id"]) == int(entry_id)), None)
    if target is None:
        raise ValueError(f"Audit entry id={entry_id} not found")
    merkle = _compute_merkle_root_from_hashes([str(r["entry_hash"]) for r in rows])
    return {
        "action": str(target["action"]),
        "entry_hash": str(target["entry_hash"]),
        "entry_id": int(target["id"]),
        "merkle_root": merkle,
        "rig_path": str(Path(rig_dir).name),
        "task_id": str(target["task_id"]),
        "timestamp": str(target["timestamp"]),
    }


def export_signed_receipt(
    rig_dir: Path,
    entry_id: int,
    out_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Sign a detached receipt via _stigmerig_rust (key seed never enters Python)."""
    import json
    from stigmerig.safe_io import atomic_write_text

    rust_mod = _load_rust_receipt_module()
    if rust_mod is None:
        raise NativeRequiredError("ED25519_NATIVE_REQUIRED", "Ed25519 receipt signing requires native _stigmerig_rust")
    fields = _read_audit_entry_for_receipt(Path(rig_dir), int(entry_id))
    signed_json = rust_mod.sign_receipt_json(json.dumps(fields))
    envelope: Dict[str, Any] = json.loads(signed_json)
    dest = Path(out_path) if out_path is not None else (Path(rig_dir) / "receipts" / f"{int(entry_id)}.receipt.json")
    atomic_write_text(dest, json.dumps(envelope, indent=2) + "\n")
    return envelope


def _verify_receipt_python_fallback(
    envelope: Mapping[str, Any],
    trusted_map: Mapping[str, str],
) -> Dict[str, Any]:
    """Pure-Python Option 1b RFC 8032 verifier fallback when native wheel is absent."""
    import base64
    import hmac
    import json
    from stigmerig.ed25519_verify import verify_ed25519_strict

    if envelope.get("schema_version") != 1:
        return {"ok": False, "code": "RECEIPT_BAD_SCHEMA", "key_id": "", "message": "unsupported schema_version"}
    key_id = envelope.get("key_id")
    pub_b64 = envelope.get("public_key_b64")
    sig_b64 = envelope.get("signature")
    payload = envelope.get("payload")
    if not all(isinstance(x, str) for x in (key_id, pub_b64, sig_b64)):
        return {"ok": False, "code": "RECEIPT_MALFORMED", "key_id": str(key_id or ""), "message": "missing fields"}
    if _has_forbidden_receipt_value(payload):
        return {"ok": False, "code": "RECEIPT_INVALID_PAYLOAD", "key_id": str(key_id), "message": "invalid payload or float"}
    try:
        pub_bytes = base64.b64decode(str(pub_b64), validate=True)
        sig_bytes = base64.b64decode(str(sig_b64), validate=True)
    except ValueError:
        return {"ok": False, "code": "RECEIPT_BAD_KEY", "key_id": str(key_id), "message": "invalid base64"}
    if len(pub_bytes) != 32:
        return {"ok": False, "code": "RECEIPT_BAD_KEY", "key_id": str(key_id), "message": "public key must be 32 bytes"}
    computed_id = hashlib.sha256(pub_bytes).hexdigest()[:16]
    if not hmac.compare_digest(computed_id, str(key_id)):
        return {"ok": False, "code": "RECEIPT_KEY_ID_MISMATCH", "key_id": str(key_id), "message": "key_id mismatch"}
    trusted_b64 = trusted_map.get(str(key_id))
    if not isinstance(trusted_b64, str):
        return {"ok": False, "code": "RECEIPT_UNTRUSTED_KEY", "key_id": str(key_id), "message": "receipt key_id is not trusted"}
    try:
        trusted_bytes = base64.b64decode(trusted_b64, validate=True)
    except ValueError:
        return {"ok": False, "code": "RECEIPT_UNTRUSTED_KEY", "key_id": str(key_id), "message": "malformed trusted key"}
    if not hmac.compare_digest(pub_bytes, trusted_bytes):
        return {"ok": False, "code": "RECEIPT_UNTRUSTED_KEY", "key_id": str(key_id), "message": "public key mismatch"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if not verify_ed25519_strict(pub_bytes, RECEIPT_PREIMAGE_PREFIX + canonical, sig_bytes):
        return {"ok": False, "code": "RECEIPT_BAD_SIGNATURE", "key_id": str(key_id), "message": "Ed25519 verify failed"}
    return {
        "ok": True,
        "code": "OK",
        "key_id": str(key_id),
        "entry_id": payload.get("entry_id"),
        "entry_hash": payload.get("entry_hash"),
        "merkle_root": payload.get("merkle_root"),
        "message": "Receipt verified (python fallback)",
    }


def _resolve_trusted_map(
    rig_dir: Optional[Path],
    trusted_keys: Optional[Mapping[str, str]],
    public_key_b64: Optional[str],
) -> Dict[str, str]:
    import base64

    if public_key_b64 is not None:
        try:
            pub_bytes = base64.b64decode(public_key_b64, validate=True)
        except ValueError:
            return {}
        if len(pub_bytes) != 32:
            return {}
        return {hashlib.sha256(pub_bytes).hexdigest()[:16]: public_key_b64}
    if trusted_keys is not None:
        return {str(k): str(v) for k, v in trusted_keys.items()}
    if rig_dir is not None:
        return load_trusted_receipt_keys(Path(rig_dir))
    return {}


def verify_signed_receipt(
    receipt_path: Path,
    *,
    rig_dir: Optional[Path] = None,
    trusted_keys: Optional[Mapping[str, str]] = None,
    public_key_b64: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify a detached signed receipt via _stigmerig_rust or pure-Python RFC 8032 fallback."""
    import json
    from stigmerig.safe_io import read_regular_nonlink_text

    try:
        raw_text = read_regular_nonlink_text(Path(receipt_path), max_bytes=1_048_576, errors="strict")
    except (OSError, ValueError) as exc:
        return {"ok": False, "code": "RECEIPT_UNREADABLE", "key_id": "", "message": str(exc)}
    trusted_map = _resolve_trusted_map(rig_dir, trusted_keys, public_key_b64)
    rust_mod = _load_rust_receipt_module()
    if rust_mod is not None:
        res_json = rust_mod.verify_receipt_json(raw_text, json.dumps(trusted_map))
        return dict(json.loads(res_json))
    try:
        envelope = json.loads(raw_text)
    except (ValueError, RecursionError):
        return {"ok": False, "code": "RECEIPT_MALFORMED", "key_id": "", "message": "invalid receipt JSON"}
    if not isinstance(envelope, Mapping):
        return {"ok": False, "code": "RECEIPT_MALFORMED", "key_id": "", "message": "receipt must be object"}
    return _verify_receipt_python_fallback(envelope, trusted_map)


__all__ = [
    "ALLOWED_MMAP_SCHEMAS",
    "AuditEntryHeader",
    "GENESIS_HASH",
    "NativeRequiredError",
    "RECEIPT_PREIMAGE_PREFIX",
    "apply_mmap_pragma",
    "compute_entry_hash",
    "compute_payload_hash",
    "export_signed_receipt",
    "get_persistent_queue_conn",
    "latest_task_audit_hash",
    "load_rig_config_cached",
    "load_trusted_receipt_keys",
    "open_wal_sqlite",
    "reset_persistent_queue_conn",
    "verify_audit_chain_conn",
    "verify_signed_receipt",
]
