"""Advisory, reparse-safe, content-addressed per-file gate cache."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path, PureWindowsPath
from typing import Any

from stigmerig.result_types import log_suppressed_error
from stigmerig.safe_io import (
    has_ancestor_reparse_link,
    is_reparse_or_junction,
    read_regular_nonlink_json,
)

CACHE_REL_PATH: Path = Path("cache") / "gate_blobs_v1.json"
CACHE_SCHEMA_VERSION: int = 1
DEFAULT_MAX_ENTRIES: int = 10_000

_MAX_CACHE_BYTES: int = 16 * 1024 * 1024
_EXCLUDED_DIR_PARTS: frozenset[str] = frozenset({
    ".stigmerig",
    ".worktrees",
    "restricted",
    "personal",
})
_SENTINEL_FILENAME: str = "DO_NOT_READ_UNLESS_REQUESTED.md"
_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")
_WARNED_REPLACE_FAILURE: bool = False

__all__ = [
    "CACHE_REL_PATH",
    "CACHE_SCHEMA_VERSION",
    "DEFAULT_MAX_ENTRIES",
    "cache_file_path",
    "compute_config_digest",
    "hash_blob_bytes",
    "is_cache_bypassed",
    "is_path_cache_eligible",
    "load_blob_cache",
    "reset_warning_state_for_tests",
    "save_blob_cache",
    "touch_lru_entry",
]


def cache_file_path(rig_dir: Path) -> Path:
    """Return the default gate blob cache path under rig_dir."""
    return rig_dir / CACHE_REL_PATH


def hash_blob_bytes(data: bytes) -> str:
    """Return the lowercase SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


def reset_warning_state_for_tests() -> None:
    """Reset the one-time stderr warning flag for deterministic tests."""
    global _WARNED_REPLACE_FAILURE
    _WARNED_REPLACE_FAILURE = False


def is_cache_bypassed(no_cache: bool = False, release_check: bool = False) -> bool:
    """Return True when caching must be bypassed (CI env, no_cache, or release_check)."""
    return bool(no_cache or release_check or os.environ.get("CI", "").strip())


def _normalize_relative_parts(rel_path: str) -> tuple[str, ...] | None:
    """Validate rel_path as a safe relative path and return normalized parts, or None."""
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
        return None
    if rel_path.startswith(("/", "\\")):
        return None
    win_path = PureWindowsPath(rel_path)
    if win_path.is_absolute() or win_path.drive or Path(rel_path).is_absolute():
        return None
    raw_parts = rel_path.replace("\\", "/").split("/")
    if ".." in raw_parts:
        return None
    parts = tuple(p for p in raw_parts if p and p != ".")
    if not parts:
        return None
    if any(p.lower() in _EXCLUDED_DIR_PARTS for p in parts):
        return None
    return parts


def _has_reparse_in_relative_chain(target: Path, ws_root: Path) -> bool:
    """Return True if target, any parent up to ws_root, or an ancestor is a reparse point."""
    if has_ancestor_reparse_link(target):
        return True
    current = target
    while True:
        if is_reparse_or_junction(current):
            return True
        if current == ws_root or current.parent == current:
            break
        current = current.parent
    return False


def _has_sentinel_in_ancestors(target: Path, ws_root: Path) -> bool:
    """Return True if any directory from target.parent up to ws_root contains the sentinel file."""
    current = target.parent
    while True:
        if os.path.lexists(current / _SENTINEL_FILENAME):
            return True
        if current == ws_root or current.parent == current:
            break
        current = current.parent
    return False


def is_path_cache_eligible(rel_path: str, ws_root: Path) -> bool:
    """Return True only when rel_path is safe, non-excluded, non-reparse, and outside sentinel dirs."""
    parts = _normalize_relative_parts(rel_path)
    if parts is None:
        return False
    target = ws_root.joinpath(*parts)
    if _has_reparse_in_relative_chain(target, ws_root):
        return False
    if _has_sentinel_in_ancestors(target, ws_root):
        return False
    return True


def _update_hasher_field(hasher: Any, tag: str, payload: bytes) -> None:
    """Feed a length-prefixed tagged field into a SHA-256 hasher."""
    tag_bytes = tag.encode("utf-8")
    hasher.update(f"{len(tag_bytes)}:".encode("ascii") + tag_bytes)
    hasher.update(f"{len(payload)}:".encode("ascii") + payload)


def _read_regular_file_bytes(path: Path) -> bytes | None:
    """Read a regular non-symlink file safely, returning None on missing or unsafe targets."""
    if is_reparse_or_junction(path) or has_ancestor_reparse_link(path):
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st_f = os.fstat(fd)
        if not stat.S_ISREG(st_f.st_mode) or stat.S_ISLNK(st_f.st_mode):
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read()
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


def _update_hasher_file(hasher: Any, section: str, path: Path) -> None:
    """Hash a config input file path and content (or sentinel when missing/reparse)."""
    norm_path = path.as_posix().encode("utf-8")
    _update_hasher_field(hasher, f"{section}:path", norm_path)
    if is_reparse_or_junction(path) or has_ancestor_reparse_link(path):
        _update_hasher_field(hasher, f"{section}:state", b"<reparse>")
        return
    data = _read_regular_file_bytes(path)
    if data is None:
        _update_hasher_field(hasher, f"{section}:state", b"<missing>")
        return
    _update_hasher_field(hasher, f"{section}:sha256", hash_blob_bytes(data).encode("ascii"))


def compute_config_digest(
    rig_dir: Path,
    trap_files: Sequence[Path],
    baseline_files: Sequence[Path],
    scanners: Sequence[str],
) -> str:
    """Compute a deterministic SHA-256 digest over rig config, traps, baselines, and scanners."""
    hasher = hashlib.sha256()
    _update_hasher_file(hasher, "rig", rig_dir / "rig.json")
    for trap_path in sorted(trap_files, key=lambda p: p.as_posix()):
        _update_hasher_file(hasher, "trap", trap_path)
    for baseline_path in sorted(baseline_files, key=lambda p: p.as_posix()):
        _update_hasher_file(hasher, "baseline", baseline_path)
    for scanner in sorted(scanners):
        _update_hasher_field(hasher, "scanner", scanner.encode("utf-8"))
    return hasher.hexdigest()


def _is_valid_entry(key: Any, value: Any) -> bool:
    """Return True when a single cache entry matches the v1 schema."""
    if not isinstance(key, str) or not key or not isinstance(value, dict):
        return False
    sha = value.get("sha256")
    findings = value.get("findings")
    if not isinstance(sha, str) or len(sha) != 64:
        return False
    if any(ch not in _HEX_CHARS for ch in sha):
        return False
    return isinstance(findings, list)


def load_blob_cache(
    cache_path: Path,
    config_digest: str,
    tool_version: str,
) -> dict[str, dict[str, Any]]:
    """Load and validate the blob cache, returning an empty dict on any miss or mismatch."""
    parent = cache_path.parent
    if is_reparse_or_junction(cache_path) or is_reparse_or_junction(parent) or has_ancestor_reparse_link(parent):
        return {}
    try:
        payload = read_regular_nonlink_json(cache_path, max_bytes=_MAX_CACHE_BYTES)
    except (OSError, ValueError):
        return {}
    schema_ver = payload.get("schema_version")
    if isinstance(schema_ver, bool) or schema_ver != CACHE_SCHEMA_VERSION:
        return {}
    if payload.get("config_digest") != config_digest or payload.get("tool_version") != tool_version:
        return {}
    entries = payload.get("entries")
    if not isinstance(entries, dict):
        return {}
    if not all(_is_valid_entry(k, v) for k, v in entries.items()):
        return {}
    return entries


def touch_lru_entry(
    entries: dict[str, dict[str, Any]],
    key: str,
    value: dict[str, Any],
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> None:
    """Insert or refresh key at the MRU end and evict oldest entries past max_entries."""
    if max_entries <= 0:
        entries.clear()
        return
    entries.pop(key, None)
    entries[key] = value
    while len(entries) > max_entries:
        entries.pop(next(iter(entries)))


def _warn_replace_failure_once(cache_path: Path, exc: OSError) -> None:
    """Emit a single stderr warning per process when atomic cache replacement fails."""
    global _WARNED_REPLACE_FAILURE
    if _WARNED_REPLACE_FAILURE:
        return
    _WARNED_REPLACE_FAILURE = True
    print(f"warning: failed to update gate blob cache {cache_path}: {exc}", file=sys.stderr)


def _cleanup_temp_file(tmp_path: str | None) -> None:
    """Best-effort removal of a temporary cache file."""
    if not tmp_path:
        return
    try:
        os.unlink(tmp_path)
    except OSError as exc:
        log_suppressed_error("gate_blob_cache.cleanup_tmp", exc)


def save_blob_cache(
    cache_path: Path,
    config_digest: str,
    tool_version: str,
    entries: Mapping[str, dict[str, Any]],
) -> bool:
    """Atomically persist the gate blob cache, failing closed on reparse links or replace errors."""
    parent = cache_path.parent
    if is_reparse_or_junction(cache_path) or is_reparse_or_junction(parent) or has_ancestor_reparse_link(parent):
        return False
    tmp_path: str | None = None
    try:
        parent.mkdir(parents=True, exist_ok=True)
        if is_reparse_or_junction(parent) or is_reparse_or_junction(cache_path):
            return False
        payload = {
            "schema_version": CACHE_SCHEMA_VERSION,
            "config_digest": config_digest,
            "tool_version": tool_version,
            "entries": dict(entries),
        }
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        fd, tmp_path = tempfile.mkstemp(prefix=".gate_blobs_", suffix=".tmp", dir=str(parent))
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, cache_path)
        tmp_path = None
        return True
    except OSError as exc:
        _cleanup_temp_file(tmp_path)
        _warn_replace_failure_once(cache_path, exc)
        return False
