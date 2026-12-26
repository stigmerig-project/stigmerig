"""Stdio JSON-RPC 2.0 MCP server wrapping typed StigmeRig CLI tools."""

from __future__ import annotations

import argparse
from contextvars import ContextVar
from dataclasses import dataclass
import datetime
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Optional, Sequence
import uuid

from stigmerig import __version__
from stigmerig.mcp_guard import (
    AirgapViolation,
    GuardConfig,
    evaluate_tool_access,
    load_guard_config,
    resolve_safe_repo_path,
    resolve_safe_rig_dir,
    validate_tool_access,
)
from stigmerig.safe_io import is_reparse_or_junction, read_regular_nonlink_json
from stigmerig.capabilities import COMPANION_CAPABILITIES, CORE_CAPABILITIES
from stigmerig.mcp_companion import (
    COMPANION_APP_MIME,
    COMPANION_APP_URI,
    dispatch_companion_tool,
    list_companion_tool_definitions,
    load_companion_html,
)
from stigmerig.mcp_tools import (
    COMPACT_TOOL_MAP,
    FORBIDDEN_FLAGS,
    ToolSpec,
    _assert_no_flag_prefix,
    _build_tool_spec,
    _normalize_string_items,
    _validate_scalar_schema,
    build_argv,
    list_compact_tool_definitions,
    list_tool_definitions,
    resolve_compact_tool_action,
)
from stigmerig.result_types import log_suppressed_error
from stigmerig.safe_io import atomic_write_text as _safe_atomic_write_text, has_sentinel_ancestor as _safe_has_sentinel

_CORE_SPECS: dict[str, ToolSpec] = {c.name: _build_tool_spec(c) for c in CORE_CAPABILITIES}
_CORE_ALLOWED_KEYS: dict[str, frozenset[str]] = {
    name: frozenset((spec.input_schema.get("properties") or {}).keys())
    for name, spec in _CORE_SPECS.items()
}
_CORE_REQUIRED_KEYS: dict[str, tuple[str, ...]] = {
    name: tuple(spec.input_schema.get("required") or ())
    for name, spec in _CORE_SPECS.items()
}
_COMPANION_SPECS: dict[str, ToolSpec] = {c.name: _build_tool_spec(c) for c in COMPANION_CAPABILITIES}
_COMPANION_NAMES: frozenset[str] = frozenset(_COMPANION_SPECS)
_ABOVE_ROOT_SENTINEL_CACHE: dict[tuple[str, tuple[str, ...]], bool] = {}

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2024-11-05", "2025-03-26", "2025-06-18")
VALID_SURFACES: tuple[str, ...] = ("full", "compact")
MAX_OUTPUT_BYTES: int = 65536
MAX_INPUT_BYTES: int = 1048576
_MAX_RBAC_KEYS: int = 64
_MAX_RBAC_STATS_BYTES: int = 262144
_STATS_FLUSH_INTERVAL_SEC: float = 2.0
_STATS_FLUSH_MAX_CALLS: int = 50
_MAX_GUIDE_CACHE_ENTRIES: int = 64
_RBAC_LOCK = threading.Lock()


def _empty_rbac_stats() -> dict[str, Any]:
    return {"schema_version": 1, "allow": 0, "deny": 0, "by_tool": {}, "by_role": {}, "by_reason": {}}


def _merge_rbac_table(target: dict[str, dict[str, int]], delta: Mapping[str, Mapping[str, int]]) -> None:
    for raw_key, counts in delta.items():
        bucket = _bucket_rbac_key(target, raw_key)
        row = target.setdefault(bucket, {"allow": 0, "deny": 0})
        row["allow"] = int(row.get("allow", 0)) + int(counts.get("allow", 0))
        row["deny"] = int(row.get("deny", 0)) + int(counts.get("deny", 0))


def _merge_rbac_stats(data: dict[str, Any], delta: Mapping[str, Any]) -> None:
    data["allow"] = int(data.get("allow", 0)) + int(delta.get("allow", 0))
    data["deny"] = int(data.get("deny", 0)) + int(delta.get("deny", 0))
    _merge_rbac_table(data.setdefault("by_tool", {}), delta.get("by_tool", {}))
    _merge_rbac_table(data.setdefault("by_role", {}), delta.get("by_role", {}))
    by_reason = data.setdefault("by_reason", {})
    for reason, count in delta.get("by_reason", {}).items():
        by_reason[reason] = int(by_reason.get(reason, 0)) + int(count)
    data["updated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _RbacStatsBuffer:
    """Thread-safe best-effort in-memory buffer for mcp_rbac_stats.json telemetry."""

    def __init__(self, session_cache: Optional[_McpSessionCache] = None) -> None:
        self._lock = threading.Lock()
        self._pending: dict[Path, dict[str, Any]] = {}
        self._count = 0
        self._last_flush = time.monotonic()
        self._session_cache = session_cache

    def record(
        self,
        rig_dir: Path,
        config: GuardConfig,
        tool_key: str,
        role_key: str,
        decision: str,
        reason: str,
    ) -> None:
        with self._lock:
            entry = self._pending.get(rig_dir)
            if entry is None:
                entry = {
                    "delta": _empty_rbac_stats(),
                    "sentinel_files": config.sentinel_files,
                    "repo_root": config.root,
                }
                self._pending[rig_dir] = entry
            _bump_rbac_counters(entry["delta"], tool_key, role_key, decision, reason)
            self._count += 1
            should_flush = (
                self._count >= _STATS_FLUSH_MAX_CALLS
                or (time.monotonic() - self._last_flush) >= _STATS_FLUSH_INTERVAL_SEC
            )
        if should_flush:
            self.flush()

    def _flush_one(self, rig_dir: Path, entry: Mapping[str, Any]) -> None:
        sentinel_files: tuple[str, ...] = entry["sentinel_files"]
        repo_root: Path = entry["repo_root"]
        if not rig_dir.is_dir():
            return
        cache = self._session_cache
        guarded = (
            cache.has_sentinel(rig_dir, sentinel_files, repo_root=repo_root)
            if cache is not None
            else _has_sentinel(rig_dir, sentinel_files, repo_root=repo_root)
        )
        if guarded:
            return
        stats_path = rig_dir / "mcp_rbac_stats.json"
        if is_reparse_or_junction(stats_path) or is_reparse_or_junction(rig_dir):
            return
        data = _load_existing_rbac_stats(stats_path)
        _merge_rbac_stats(data, entry["delta"])
        _write_atomic_rbac_stats(stats_path, rig_dir, data)

    def flush(self, *, blocking: bool = True) -> None:
        if not self._lock.acquire(blocking=blocking):
            return
        try:
            if not self._pending:
                return
            if not _RBAC_LOCK.acquire(blocking=blocking):
                return
            try:
                pending = self._pending
                self._pending = {}
                self._count = 0
                self._last_flush = time.monotonic()
                for rig_dir, entry in pending.items():
                    self._flush_one(rig_dir, entry)
            finally:
                _RBAC_LOCK.release()
        finally:
            self._lock.release()


def _bucket_rbac_key(table: dict[str, dict[str, int]], raw_key: str) -> str:
    if raw_key in table:
        return raw_key
    if len(table) >= _MAX_RBAC_KEYS:
        return "<other>"
    return raw_key


def _bump_rbac_counters(stats: dict[str, Any], tool_key: str, role_key: str, decision: str, reason: str) -> None:
    stats[decision] = int(stats.get(decision, 0)) + 1
    by_tool = stats.setdefault("by_tool", {})
    t_key = _bucket_rbac_key(by_tool, tool_key)
    t_row = by_tool.setdefault(t_key, {"allow": 0, "deny": 0})
    t_row[decision] = int(t_row.get(decision, 0)) + 1
    by_role = stats.setdefault("by_role", {})
    r_key = _bucket_rbac_key(by_role, role_key)
    r_row = by_role.setdefault(r_key, {"allow": 0, "deny": 0})
    r_row[decision] = int(r_row.get(decision, 0)) + 1
    by_reason = stats.setdefault("by_reason", {})
    by_reason[reason] = int(by_reason.get(reason, 0)) + 1


def _above_root_has_sentinel(repo_root: Path, sentinel_files: Sequence[str]) -> bool:
    """Scan ancestors strictly above repo_root once per startup and cache the result."""
    key = (str(repo_root), tuple(sentinel_files))
    cached = _ABOVE_ROOT_SENTINEL_CACHE.get(key)
    if cached is not None:
        return cached
    found = False
    for anc in repo_root.parents:
        if anc.is_dir() and any(os.path.lexists(anc / name) for name in sentinel_files):
            found = True
            break
    _ABOVE_ROOT_SENTINEL_CACHE[key] = found
    return found


def _has_sentinel(rig_dir: Path, sentinel_files: Sequence[str], repo_root: Optional[Path] = None) -> bool:
    """Check cached above-root sentinels plus components below repo_root only."""
    stop = repo_root if repo_root is not None else rig_dir.parent
    if _above_root_has_sentinel(stop, sentinel_files):
        return True
    if _safe_has_sentinel(rig_dir, stop_root=stop):
        return True
    cur = rig_dir
    while True:
        if any(os.path.lexists(cur / name) for name in sentinel_files):
            return True
        if cur == stop or cur.parent == cur:
            break
        cur = cur.parent
    return False


def _load_existing_rbac_stats(stats_path: Path) -> dict[str, Any]:
    empty = _empty_rbac_stats()
    if not stats_path.is_file():
        return empty
    try:
        if stats_path.stat().st_size > _MAX_RBAC_STATS_BYTES:
            return empty
        loaded = read_regular_nonlink_json(stats_path, max_bytes=_MAX_RBAC_STATS_BYTES)
        if isinstance(loaded, dict) and loaded.get("schema_version") == 1:
            return loaded
    except (OSError, ValueError) as exc:
        log_suppressed_error("mcp_server.load_rbac_stats", exc)
    return empty


def _write_atomic_rbac_stats(stats_path: Path, rig_dir: Path, data: dict[str, Any]) -> None:
    try:
        _safe_atomic_write_text(stats_path, json.dumps(data, separators=(",", ":")))
    except (OSError, ValueError) as exc:
        log_suppressed_error("mcp_server.write_rbac_stats", exc)


def _validate_surface(surface: str) -> str:
    if surface not in VALID_SURFACES:
        raise ValueError(f"Invalid MCP surface {surface!r}; expected one of {VALID_SURFACES}")
    return surface


def _log_rbac_deny_worm(
    config: GuardConfig,
    target_rig: Optional[Path],
    tool_key: str,
    role_key: str,
    reason: str,
) -> None:
    """Append authoritative WORM audit_log row for RBAC denial when target_rig is initialized and safe."""
    if target_rig is None or not target_rig.is_dir():
        return
    if _has_sentinel(target_rig, config.sentinel_files, repo_root=config.root):
        return
    audit_db = target_rig / "audit.db"
    if is_reparse_or_junction(target_rig) or is_reparse_or_junction(audit_db) or not audit_db.is_file():
        return
    payload = json.dumps(
        {
            "denial_id": str(uuid.uuid4()),
            "tool": tool_key,
            "role": role_key,
            "reason": reason,
        },
        separators=(",", ":"),
    )
    try:
        from stigmerig.db import StigmeRigDB

        StigmeRigDB(rig_dir=target_rig).log_audit(
            task_id="MCP-RBAC",
            action="mcp_rbac_deny",
            agent=role_key,
            verification_status="denied",
            payload=payload,
        )
    except (OSError, ValueError, FileNotFoundError):
        return


def _is_rig_sentinel_guarded(rig_dir: Path, sentinel_files: Sequence[str], repo_root: Path) -> bool:
    cache = _ACTIVE_SESSION_CACHE.get()
    if cache is not None:
        return cache.has_sentinel(rig_dir, sentinel_files, repo_root=repo_root)
    return _has_sentinel(rig_dir, sentinel_files, repo_root=repo_root)


def _write_sync_rbac_stats(
    config: GuardConfig,
    rig_dir: Path,
    stats_fields: tuple[str, str, str, str],
) -> None:
    tool_key, role_key, decision, reason = stats_fields
    if not rig_dir.is_dir() or _is_rig_sentinel_guarded(rig_dir, config.sentinel_files, config.root):
        return
    stats_path = rig_dir / "mcp_rbac_stats.json"
    if is_reparse_or_junction(stats_path) or is_reparse_or_junction(rig_dir):
        return
    with _RBAC_LOCK:
        data = _load_existing_rbac_stats(stats_path)
        _bump_rbac_counters(data, tool_key, role_key, decision, reason)
        data["updated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        _write_atomic_rbac_stats(stats_path, rig_dir, data)


def _record_mcp_rbac_decision(
    config: GuardConfig,
    target_rig: Optional[Path],
    tool_name: str,
    role: Optional[str],
    decision: str,
    reason: str,
) -> None:
    if not config.audit_rbac:
        return
    tool_key = tool_name if (tool_name in _CORE_SPECS or tool_name in _COMPANION_NAMES) else "<unknown_tool>"
    clean_role = (role or "default").strip() or "default"
    role_key = clean_role if (clean_role == "default" or clean_role in config.role_tool_allowlists) else "<unknown_role>"
    if decision == "deny":
        _log_rbac_deny_worm(config, target_rig, tool_key, role_key, reason)
    rig_dir = target_rig if target_rig is not None else (config.root / ".stigmerig")
    stats_buf = _ACTIVE_STATS_BUFFER.get()
    if stats_buf is not None and os.environ.get("STIGMERIG_MCP_STATS_FLUSH") != "sync":
        stats_buf.record(rig_dir, config, tool_key, role_key, decision, reason)
        return
    _write_sync_rbac_stats(config, rig_dir, (tool_key, role_key, decision, reason))


def negotiate_protocol_version(client_version: Optional[str]) -> str:
    """Echo supported MCP protocol version or return the newest supported version."""
    if isinstance(client_version, str) and client_version in SUPPORTED_PROTOCOL_VERSIONS:
        return client_version
    return SUPPORTED_PROTOCOL_VERSIONS[-1]


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _truncate_output(text: str, limit_bytes: int = MAX_OUTPUT_BYTES) -> str:
    """Bound UTF-8 output size to limit_bytes without encoding huge payloads."""
    snippet = text if len(text) <= limit_bytes else text[: limit_bytes + 1]
    encoded = snippet.encode("utf-8", errors="replace")
    if len(encoded) <= limit_bytes and len(text) <= limit_bytes:
        return text
    clipped = encoded[:limit_bytes].decode("utf-8", errors="ignore")
    return clipped + "\n... [OUTPUT TRUNCATED AT 64KB]"


def _validate_tool_paths(
    config: GuardConfig,
    spec: ToolSpec,
    arguments: Mapping[str, Any],
    base_dir: Any,
) -> None:
    """Enforce repo-relative airgap containment on all path-typed tool arguments."""
    for field in spec.path_fields:
        val = arguments.get(field)
        if val is not None:
            if not isinstance(val, str):
                raise ValueError(f"Path argument '{field}' must be a string")
            resolve_safe_repo_path(config, val, base_dir=base_dir)
    for field in spec.list_path_fields:
        val = arguments.get(field)
        if val is None:
            continue
        if not isinstance(val, (str, list, tuple)):
            raise ValueError(f"Path argument '{field}' must be a string or list of strings")
        items = [val] if isinstance(val, str) else list(val)
        for item in items:
            if not isinstance(item, str):
                raise ValueError(f"Path argument '{field}' entries must be strings")
            resolve_safe_repo_path(config, item, base_dir=base_dir)


# _INPROCESS_TOOLS is derived below from _STATELESS_INPROC_HANDLERS | _RIG_INPROC_HANDLERS.


def _format_tool_output(proc: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    """Convert subprocess output and exit code into an MCP CallToolResult."""
    stdout_text = (proc.stdout or "").strip()
    stderr_text = (proc.stderr or "").strip()
    parts = [part for part in (stdout_text, stderr_text) if part]
    body = "\n".join(parts) if parts else f"(no output; exit code {proc.returncode})"
    if proc.returncode != 0:
        body = f"Exit code {proc.returncode}\n{body}"
    return {
        "content": [{"type": "text", "text": _truncate_output(body)}],
        "isError": proc.returncode != 0,
    }


def _format_inproc_result(rc: int, body: str) -> dict[str, Any]:
    text = body.strip() or f"(no output; exit code {rc})"
    if rc != 0:
        text = f"Exit code {rc}\n{text}"
    return {"content": [{"type": "text", "text": _truncate_output(text)}], "isError": rc != 0}


def _as_str_list(val: Any) -> Optional[list[str]]:
    if val is None:
        return None
    return [val] if isinstance(val, str) else list(val)


def _open_initialized_rig(resolved_rig: Path) -> Any:
    from stigmerig.db import StigmeRigDB

    rig = StigmeRigDB(rig_dir=resolved_rig)
    missing = [n for n, p in (("queue.db", rig.queue_db_path), ("audit.db", rig.audit_db_path)) if not p.is_file()]
    if missing:
        raise FileNotFoundError(f"Uninitialized StigmeRig directory {rig.rig_dir} (missing {', '.join(missing)}); run 'stigmerig init'")
    return rig


def _rig_fingerprint(resolved_rig: Path) -> int:
    """Return rig.json st_mtime_ns (1 stat) for session cache invalidation."""
    try:
        return int(os.stat(resolved_rig / "rig.json").st_mtime_ns)
    except OSError:
        return 0


class _McpSessionCache:
    """Per-stdio-session cache of resolved rigs, StigmeRigDB handles, sentinels, and guide output."""

    def __init__(self) -> None:
        self._entries: dict[Path, tuple[int, Any]] = {}
        self._resolved_rigs: dict[tuple[Any, ...], tuple[Path, int]] = {}
        self._guide_cache: dict[tuple[Path, int, str, Optional[str]], tuple[bool, str]] = {}
        self._sentinel_cache: dict[tuple[str, tuple[str, ...], str], bool] = {}
        self._lock = threading.Lock()

    def current_fp(self, resolved_rig: Path) -> int:
        hint = _ACTIVE_RIG_FP.get()
        if hint is not None and hint[0] == resolved_rig:
            return hint[1]
        return _rig_fingerprint(resolved_rig)

    def resolve_rig(self, config: GuardConfig, raw_rig: str) -> tuple[Path, int]:
        cache_key = (config.root, config.allowed_rigs, config.blocked_dirs, config.sentinel_files, raw_rig)
        with self._lock:
            cached = self._resolved_rigs.get(cache_key)
        if cached is not None:
            resolved_rig, cached_mtime = cached
            current_mtime = _rig_fingerprint(resolved_rig)
            if current_mtime == cached_mtime:
                return resolved_rig, current_mtime
        resolved_rig = resolve_safe_rig_dir(config, raw_rig)
        current_mtime = _rig_fingerprint(resolved_rig)
        with self._lock:
            self._resolved_rigs[cache_key] = (resolved_rig, current_mtime)
        return resolved_rig, current_mtime

    def has_sentinel(self, rig_dir: Path, sentinel_files: Sequence[str], repo_root: Optional[Path] = None) -> bool:
        key = (str(rig_dir), tuple(sentinel_files), str(repo_root) if repo_root is not None else "")
        with self._lock:
            cached = self._sentinel_cache.get(key)
        if cached is not None:
            return cached
        found = _has_sentinel(rig_dir, sentinel_files, repo_root=repo_root)
        with self._lock:
            self._sentinel_cache[key] = found
        return found

    @staticmethod
    def _guide_key(resolved_rig: Path, fp: int, arguments: Mapping[str, Any]) -> Optional[tuple[Path, int, str, Optional[str]]]:
        tier = arguments.get("tier") or "L1"
        topic = arguments.get("topic")
        if not isinstance(tier, str) or (topic is not None and not isinstance(topic, str)):
            return None
        return (resolved_rig, fp, tier, topic)

    def get_guide_cached(self, resolved_rig: Path, arguments: Mapping[str, Any]) -> Optional[dict[str, Any]]:
        key = self._guide_key(resolved_rig, self.current_fp(resolved_rig), arguments)
        if key is None:
            return None
        with self._lock:
            hit = self._guide_cache.get(key)
        if hit is None:
            return None
        is_err, text = hit
        return {"content": [{"type": "text", "text": text}], "isError": is_err}

    def put_guide_cached(self, resolved_rig: Path, arguments: Mapping[str, Any], result: Mapping[str, Any]) -> None:
        if result.get("isError"):
            return
        fp = self.current_fp(resolved_rig)
        key = self._guide_key(resolved_rig, fp, arguments)
        if key is None:
            return
        content = result.get("content") or ()
        text = str(content[0].get("text", "")) if content else ""
        with self._lock:
            stale = [k for k in self._guide_cache if k[0] == resolved_rig and k[1] != fp]
            for old_key in stale:
                del self._guide_cache[old_key]
            if len(self._guide_cache) >= _MAX_GUIDE_CACHE_ENTRIES and key not in self._guide_cache:
                self._guide_cache.pop(next(iter(self._guide_cache)))
            self._guide_cache[key] = (False, text)

    def get_rig(self, resolved_rig: Path) -> Any:
        hint = _ACTIVE_RIG_FP.get()
        if hint is not None and hint[0] == resolved_rig:
            key = resolved_rig
            fp = hint[1]
        else:
            key = resolved_rig.resolve()
            fp = _rig_fingerprint(key)
        with self._lock:
            existing = self._entries.get(key)
            if existing is not None and existing[0] == fp:
                return existing[1]
            if existing is not None:
                self._safe_close(existing[1])
                del self._entries[key]
            rig = _open_initialized_rig(resolved_rig)
            if callable(getattr(rig, "enable_persistent_mode", None)):
                rig.enable_persistent_mode()
            self._entries[key] = (fp, rig)
            return rig

    @staticmethod
    def _safe_close(rig: Any) -> None:
        closer = getattr(rig, "close", None)
        if callable(closer):
            try:
                closer()
            except Exception as exc:
                log_suppressed_error("mcp_server.cache_close", exc)

    def close_all(self) -> None:
        with self._lock:
            items = list(self._entries.values())
            self._entries.clear()
            self._resolved_rigs.clear()
            self._guide_cache.clear()
            self._sentinel_cache.clear()
        for _fp, rig in items:
            self._safe_close(rig)


from stigmerig.mcp_inproc import (
    _NATIVE_INPROC_HANDLERS,
    _NATIVE_NEEDS_RIG,
    _RIG_INPROC_HANDLERS,
    _STATELESS_INPROC_HANDLERS,
    _h_audit_log,
    _h_audit_summary,
    _h_audit_verify,
    _h_board_sync,
    _h_plan_advance,
    _h_task_cancel,
    _h_task_claim,
    _h_task_create,
    _h_task_defer,
    _h_task_fail,
    _h_task_get,
    _h_task_list,
    _inproc_audit_verify,
    _inproc_doctor,
    _inproc_guide,
    _inproc_misc,
    _inproc_nist_report,
    _inproc_plan_phases,
    _inproc_policy,
    _inproc_stateless,
    _inproc_task_basic,
    _inproc_task_review,
    _inproc_telemetry,
    _inproc_telemetry_bundle,
    _inproc_telemetry_rbac,
)

_INPROCESS_TOOLS: frozenset[str] = (
    frozenset(_STATELESS_INPROC_HANDLERS) | frozenset(_RIG_INPROC_HANDLERS)
)
_ALL_INPROC_TOOLS: frozenset[str] = _INPROCESS_TOOLS | frozenset(_NATIVE_INPROC_HANDLERS)


_ACTIVE_SESSION_CACHE: ContextVar[Optional[_McpSessionCache]] = ContextVar("_ACTIVE_SESSION_CACHE", default=None)
_ACTIVE_STATS_BUFFER: ContextVar[Optional[_RbacStatsBuffer]] = ContextVar("_ACTIVE_STATS_BUFFER", default=None)
_ACTIVE_RIG_FP: ContextVar[Optional[tuple[Path, int]]] = ContextVar("_ACTIVE_RIG_FP", default=None)


def _dispatch_inprocess(
    tool_name: str,
    arguments: Mapping[str, Any],
    resolved_rig: Path,
    ctx: _CallContext,
    *,
    config: Optional[GuardConfig] = None,
    role: Optional[str] = None,
) -> dict[str, Any]:
    try:
        active_cache = ctx.session_cache if ctx.session_cache is not None else _ACTIVE_SESSION_CACHE.get()
        if tool_name == "stigmerig_guide" and active_cache is not None:
            cached = active_cache.get_guide_cached(resolved_rig, arguments)
            if cached is not None:
                return cached
        if (stateless := _STATELESS_INPROC_HANDLERS.get(tool_name)) is not None:
            result = _format_inproc_result(*stateless(arguments, resolved_rig, config=config, role=role))
            if tool_name == "stigmerig_guide" and active_cache is not None:
                active_cache.put_guide_cached(resolved_rig, arguments, result)
            return result
        if (native := _NATIVE_INPROC_HANDLERS.get(tool_name)) is not None:
            rig = (active_cache.get_rig(resolved_rig) if active_cache is not None else _open_initialized_rig(resolved_rig)) if tool_name in _NATIVE_NEEDS_RIG else None
            return _format_inproc_result(*native(arguments, rig, resolved_rig, ctx.session_id, config=config, role=role))
        rig = active_cache.get_rig(resolved_rig) if active_cache is not None else _open_initialized_rig(resolved_rig)
        if (handler := _RIG_INPROC_HANDLERS.get(tool_name)) is None:
            raise ValueError(f"Unknown in-process tool: {tool_name}")
        return _format_inproc_result(*handler(arguments, rig, resolved_rig, ctx.session_id, config=config, role=role))
    except AirgapViolation:
        raise
    except Exception as exc:
        return _format_inproc_result(1, f"[ERROR] {exc}")


def _run_bounded_popen(
    argv: list[str],
    cwd: Path,
    timeout: int,
    env: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    """Execute subprocess via Popen and cap buffered output bytes incrementally."""
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        shell=False,
        env=env,
    )
    chunks: list[bytes] = []
    collected = 0

    def _drain() -> None:
        nonlocal collected
        assert proc.stdout is not None
        while True:
            buf = proc.stdout.read(8192)
            if not buf:
                break
            keep = max(0, (MAX_OUTPUT_BYTES + 1) - collected)
            if keep > 0:
                chunks.append(buf[:keep])
                collected += min(len(buf), keep)

    reader = threading.Thread(target=_drain, daemon=True)
    reader.start()
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        reader.join(timeout=1.0)
        raise
    reader.join(timeout=2.0)
    text = b"".join(chunks).decode("utf-8", errors="replace")
    return subprocess.CompletedProcess(argv, rc, stdout=text, stderr="")


def _run_subprocess_tool(
    req_id: Any,
    argv: list[str],
    cwd: Path,
    timeout: int,
    runner: Optional[Callable[..., subprocess.CompletedProcess[str]]],
) -> dict[str, Any]:
    env = {**os.environ, "PYTHONUTF8": "1"}
    try:
        if runner is not None:
            proc = runner(
                argv, cwd=str(cwd), capture_output=True, text=True,
                encoding="utf-8", errors="replace", shell=False, timeout=timeout, env=env,
            )
        else:
            proc = _run_bounded_popen(argv, cwd, timeout, env)
    except subprocess.TimeoutExpired:
        return _jsonrpc_result(req_id, {"content": [{"type": "text", "text": f"Command timed out after {timeout}s"}], "isError": True})
    return _jsonrpc_result(req_id, _format_tool_output(proc))


def _validate_inproc_field(spec: ToolSpec, key: str, value: Any) -> None:
    """Validate one in-process argument against ToolSpec matching mcp_tools._append_field_args."""
    if value is None:
        return
    flag = spec.flag_map[key]
    if flag in FORBIDDEN_FLAGS:
        raise ValueError(f"Forbidden flag mapped for '{key}': {flag}")
    if key in spec.bool_flags:
        if not isinstance(value, bool):
            raise ValueError(f"Argument '{key}' must be boolean")
        return
    if key in spec.multi_value_flags:
        for item in _normalize_string_items(key, value, allow_empty=False):
            _assert_no_flag_prefix(key, item)
        return
    if key in spec.repeatable_flags:
        for item in _normalize_string_items(key, value, allow_empty=True):
            _assert_no_flag_prefix(key, item)
        return
    if isinstance(value, bool):
        raise ValueError(f"Argument '{key}' cannot be boolean")
    _validate_scalar_schema(spec, key, value)
    if key in spec.path_fields:
        _assert_no_flag_prefix(key, str(value))


def _validate_inproc_arguments(
    tool_name: str,
    spec: ToolSpec,
    arguments: Mapping[str, Any],
) -> None:
    """Validate in-process tool arguments using cached ToolSpec without constructing argv."""
    if not isinstance(arguments, Mapping):
        raise ValueError("Tool arguments must be an object mapping")
    allowed_keys = _CORE_ALLOWED_KEYS.get(tool_name)
    if allowed_keys is None:
        allowed_keys = frozenset((spec.input_schema.get("properties") or {}).keys())
    for key in arguments:
        if key not in allowed_keys:
            unknown = sorted(set(arguments.keys()) - allowed_keys)
            raise ValueError(f"Unknown argument(s) for {tool_name}: {unknown}")
    required_keys = _CORE_REQUIRED_KEYS.get(tool_name)
    if required_keys is None:
        required_keys = tuple(spec.input_schema.get("required") or ())
    for req in required_keys:
        val = arguments.get(req)
        if val is None or (isinstance(val, str) and not val.strip()):
            raise ValueError(f"Missing required argument '{req}' for {tool_name}")
    for key, value in arguments.items():
        if key in spec.flag_map:
            _validate_inproc_field(spec, key, value)


def _deny_tool_access(
    config: GuardConfig,
    req_id: Any,
    call_info: tuple[str, ToolSpec, str, Optional[str]],
    reason: str,
) -> dict[str, Any]:
    tool_name, _spec, raw_rig, role = call_info
    try:
        audit_rig: Optional[Path] = resolve_safe_rig_dir(config, raw_rig)
    except (AirgapViolation, KeyError, TypeError, ValueError):
        audit_rig = None
    _record_mcp_rbac_decision(config, audit_rig, tool_name, role, "deny", reason)
    try:
        validate_tool_access(config, tool_name, role=role)
    except AirgapViolation as exc:
        return _jsonrpc_error(req_id, -32001, f"Airgap violation: {exc}")
    return _jsonrpc_error(req_id, -32001, f"Airgap violation: {reason}")


def _resolve_rig_with_cache(config: GuardConfig, raw_rig: str) -> Path:
    active_cache = _ACTIVE_SESSION_CACHE.get()
    if active_cache is None:
        return resolve_safe_rig_dir(config, raw_rig)
    resolved_rig, fp = active_cache.resolve_rig(config, raw_rig)
    _ACTIVE_RIG_FP.set((resolved_rig, fp))
    return resolved_rig


def _authorize_and_build_argv(
    config: GuardConfig,
    req_id: Any,
    call_info: tuple[str, ToolSpec, str, Optional[str]],
    arguments: Mapping[str, Any],
    session_id: str,
    *,
    is_inproc: bool = False,
) -> tuple[Optional[Path], Optional[list[str]], Optional[dict[str, Any]]]:
    tool_name, spec, raw_rig, role = call_info
    allowed, reason = evaluate_tool_access(config, tool_name, role=role)
    if not allowed:
        return None, None, _deny_tool_access(config, req_id, call_info, reason)
    try:
        resolved_rig = _resolve_rig_with_cache(config, raw_rig)
    except AirgapViolation as exc:
        _record_mcp_rbac_decision(config, None, tool_name, role, "deny", "rig_dir_violation")
        return None, None, _jsonrpc_error(req_id, -32001, f"Airgap violation: {exc}")
    except (KeyError, TypeError, ValueError) as exc:
        return None, None, _jsonrpc_error(req_id, -32602, str(exc))
    try:
        _validate_tool_paths(config, spec, arguments, resolved_rig.parent)
        if is_inproc:
            _validate_inproc_arguments(tool_name, spec, arguments)
            argv: Optional[list[str]] = None
        else:
            argv = build_argv(tool_name, arguments, resolved_rig, session_id=session_id)
    except AirgapViolation as exc:
        _record_mcp_rbac_decision(config, resolved_rig, tool_name, role, "deny", "path_violation")
        return None, None, _jsonrpc_error(req_id, -32001, f"Airgap violation: {exc}")
    except (KeyError, TypeError, ValueError) as exc:
        return None, None, _jsonrpc_error(req_id, -32602, str(exc))
    _record_mcp_rbac_decision(config, resolved_rig, tool_name, role, "allow", "allowed")
    return resolved_rig, argv, None


def _resolve_compact_call(
    req_id: Any,
    tool_name: str,
    arguments: Mapping[str, Any],
) -> tuple[Optional[str], Optional[Mapping[str, Any]], Optional[dict[str, Any]]]:
    if tool_name not in COMPACT_TOOL_MAP:
        return None, None, _jsonrpc_error(req_id, -32602, f"Unknown compact tool: {tool_name}")
    extra_keys = set(arguments.keys()) - {"action", "args", "rig_dir"}
    if extra_keys:
        return None, None, _jsonrpc_error(req_id, -32602, f"Unexpected compact argument(s): {', '.join(sorted(extra_keys))}")
    try:
        target_tool = resolve_compact_tool_action(tool_name, arguments.get("action"))
    except ValueError as exc:
        return None, None, _jsonrpc_error(req_id, -32602, str(exc))
    raw_inner = arguments.get("args")
    if raw_inner is None:
        inner: dict[str, Any] = {}
    elif isinstance(raw_inner, Mapping):
        inner = dict(raw_inner)
    else:
        return None, None, _jsonrpc_error(req_id, -32602, "compact 'args' must be an object")
    if "rig_dir" in arguments and "rig_dir" not in inner:
        inner["rig_dir"] = arguments["rig_dir"]
    return target_tool, inner, None


@dataclass(frozen=True)
class _CallContext:
    """Execution parameters for a single MCP tools/call invocation."""

    session_id: str
    default_timeout: int
    runner: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None
    surface: str = "full"
    session_cache: Optional[_McpSessionCache] = None


def _prepare_tool_call(
    req_id: Any,
    params: Any,
    surface: str,
) -> tuple[Optional[str], Optional[Mapping[str, Any]], Optional[dict[str, Any]]]:
    if not isinstance(params, Mapping) or not isinstance(params.get("name"), str):
        return None, None, _jsonrpc_error(req_id, -32602, "tools/call requires string 'name'")
    raw_tool_name = params["name"]
    arguments = params.get("arguments")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, Mapping):
        return None, None, _jsonrpc_error(req_id, -32602, "tools/call 'arguments' must be an object")
    if surface == "compact":
        return _resolve_compact_call(req_id, raw_tool_name, arguments)
    return raw_tool_name, arguments, None


def _execute_companion_tool_call(
    req_id: Any,
    tool_name: str,
    arguments: Mapping[str, Any],
    config: GuardConfig,
) -> dict[str, Any]:
    raw_rig = arguments.get("rig_dir", ".stigmerig")
    if not isinstance(raw_rig, str):
        return _jsonrpc_error(req_id, -32602, "'rig_dir' must be a string")
    role = os.environ.get("STIGMERIG_MCP_ROLE") or None
    allowed, reason = evaluate_tool_access(config, tool_name, role=role)
    if not allowed:
        try:
            audit_rig: Optional[Path] = resolve_safe_rig_dir(config, raw_rig)
        except (AirgapViolation, KeyError, TypeError, ValueError):
            audit_rig = None
        _record_mcp_rbac_decision(config, audit_rig, tool_name, role, "deny", reason)
        return _jsonrpc_error(req_id, -32001, f"Airgap violation: {reason}")
    try:
        resolved_rig = resolve_safe_rig_dir(config, raw_rig)
    except AirgapViolation as exc:
        _record_mcp_rbac_decision(config, None, tool_name, role, "deny", "rig_dir_violation")
        return _jsonrpc_error(req_id, -32001, f"Airgap violation: {exc}")
    except (KeyError, TypeError, ValueError) as exc:
        return _jsonrpc_error(req_id, -32602, str(exc))
    comp_spec = _COMPANION_SPECS.get(tool_name)
    if comp_spec is not None:
        try:
            _validate_tool_paths(config, comp_spec, arguments, resolved_rig.parent)
        except AirgapViolation as exc:
            _record_mcp_rbac_decision(config, resolved_rig, tool_name, role, "deny", "path_violation")
            return _jsonrpc_error(req_id, -32001, f"Airgap violation: {exc}")
        except (KeyError, TypeError, ValueError) as exc:
            return _jsonrpc_error(req_id, -32602, str(exc))
    _record_mcp_rbac_decision(config, resolved_rig, tool_name, role, "allow", "allowed")
    try:
        rc, text = dispatch_companion_tool(tool_name, arguments, resolved_rig)
    except PermissionError as exc:
        _record_mcp_rbac_decision(config, resolved_rig, tool_name, role, "deny", "sentinel_violation")
        return _jsonrpc_error(req_id, -32001, f"Airgap violation: {exc}")
    except (ValueError, OSError) as exc:
        return _jsonrpc_result(req_id, _format_inproc_result(1, f"[ERROR] {exc}"))
    return _jsonrpc_result(req_id, _format_inproc_result(rc, text))


def _start_warm_telemetry_timer() -> int | None:
    """Return perf_counter_ns start timestamp when warm_mcp telemetry is enabled."""
    return time.perf_counter_ns() if os.environ.get("STIGMERIG_ENGINE_TELEMETRY") == "1" else None


def _maybe_record_warm_telemetry(resolved_rig: Path, tool_name: str, start_ns: int | None) -> None:
    """Record warm_mcp invocation timing when STIGMERIG_ENGINE_TELEMETRY=1."""
    if start_ns is None:
        return
    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    try:
        from stigmerig.engine_telemetry import record_invocation

        record_invocation(resolved_rig, "warm_mcp", tool_name, elapsed_ms)
    except (OSError, ValueError) as exc:
        log_suppressed_error("mcp.warm_telemetry", exc)


def _run_inproc_tool_checked(
    req_id: Any,
    call_meta: tuple[str, Mapping[str, Any], Path],
    config: GuardConfig,
    role: Optional[str],
    ctx: _CallContext,
) -> dict[str, Any]:
    tool_name, arguments, resolved_rig = call_meta
    try:
        inproc_res = _dispatch_inprocess(
            tool_name, arguments, resolved_rig, ctx, config=config, role=role
        )
    except AirgapViolation as exc:
        reason = str(getattr(exc, "code", "") or "permission_denied")
        _record_mcp_rbac_decision(config, resolved_rig, tool_name, role, "deny", reason)
        return _jsonrpc_error(req_id, -32001, f"Airgap violation: {exc}")
    return _jsonrpc_result(req_id, inproc_res)


def _dispatch_authorized_call(
    req_id: Any,
    call_meta: tuple[str, ToolSpec, Mapping[str, Any], Path, Optional[list[str]]],
    config: GuardConfig,
    role: Optional[str],
    ctx: _CallContext,
    is_inproc: bool,
) -> dict[str, Any]:
    tool_name, spec, arguments, resolved_rig, argv = call_meta
    start_ns = _start_warm_telemetry_timer()
    if is_inproc:
        resp = _run_inproc_tool_checked(req_id, (tool_name, arguments, resolved_rig), config, role, ctx)
    elif argv is not None:
        resp = _run_subprocess_tool(req_id, argv, resolved_rig.parent, max(ctx.default_timeout, spec.timeout_sec), ctx.runner)
    else:
        return _jsonrpc_error(req_id, -32602, "Authorization failed")
    _maybe_record_warm_telemetry(resolved_rig, tool_name, start_ns)
    return resp


def _execute_tool_call(
    req_id: Any,
    params: Any,
    config: GuardConfig,
    ctx: _CallContext,
) -> dict[str, Any]:
    """Validate, contain, and run a single typed MCP tools/call request."""
    _validate_surface(ctx.surface)
    tool_name, arguments, prep_err = _prepare_tool_call(req_id, params, ctx.surface)
    if prep_err is not None or tool_name is None or arguments is None:
        return prep_err or _jsonrpc_error(req_id, -32602, "Invalid tool call")

    if tool_name in _COMPANION_NAMES:
        return _execute_companion_tool_call(req_id, tool_name, arguments, config)

    spec = _CORE_SPECS.get(tool_name)
    if spec is None:
        return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")

    raw_rig = arguments.get("rig_dir", ".stigmerig")
    if not isinstance(raw_rig, str):
        return _jsonrpc_error(req_id, -32602, "'rig_dir' must be a string")

    role = os.environ.get("STIGMERIG_MCP_ROLE") or None
    is_inproc = ctx.runner is None and tool_name in _ALL_INPROC_TOOLS
    fp_token = _ACTIVE_RIG_FP.set(None)
    try:
        resolved_rig, argv, err = _authorize_and_build_argv(
            config, req_id, (tool_name, spec, raw_rig, role), arguments, ctx.session_id, is_inproc=is_inproc
        )
        if err is not None or resolved_rig is None or (not is_inproc and argv is None):
            return err or _jsonrpc_error(req_id, -32602, "Authorization failed")
        return _dispatch_authorized_call(
            req_id, (tool_name, spec, arguments, resolved_rig, argv), config, role, ctx, is_inproc
        )
    finally:
        _ACTIVE_RIG_FP.reset(fp_token)


def _handle_tools_list(req_id: Any, config: GuardConfig, surface: str) -> dict[str, Any]:
    """Return MCP tools/list entries filtered by active role and surface."""
    role = os.environ.get("STIGMERIG_MCP_ROLE") or None

    def _is_allowed(name: str) -> bool:
        return evaluate_tool_access(config, name, role=role)[0]

    if surface == "compact":
        tools = list_compact_tool_definitions(allowed_predicate=_is_allowed)
    else:
        tools = [t for t in list_tool_definitions() if _is_allowed(t["name"])]
        tools.extend(list_companion_tool_definitions(allowed_predicate=_is_allowed))
    return _jsonrpc_result(req_id, {"tools": tools})


def _handle_resources_list(req_id: Any, config: GuardConfig) -> dict[str, Any]:
    role = os.environ.get("STIGMERIG_MCP_ROLE") or None
    allowed, reason = evaluate_tool_access(config, "stigmerig_resources_list", role=role)
    if not allowed:
        _record_mcp_rbac_decision(config, None, "stigmerig_resources_list", role, "deny", reason)
        return _jsonrpc_error(req_id, -32001, f"Airgap violation: {reason}")
    _record_mcp_rbac_decision(config, None, "stigmerig_resources_list", role, "allow", "allowed")
    return _jsonrpc_result(
        req_id,
        {
            "resources": [
                {
                    "uri": COMPANION_APP_URI,
                    "name": "StigmeRig Companion",
                    "description": "Offline SEP-1865 StigmeRig side-pane companion UI.",
                    "mimeType": COMPANION_APP_MIME,
                }
            ]
        },
    )


def _handle_resources_read(req_id: Any, params: Any, config: GuardConfig) -> dict[str, Any]:
    role = os.environ.get("STIGMERIG_MCP_ROLE") or None
    allowed, reason = evaluate_tool_access(config, "stigmerig_resources_read", role=role)
    if not allowed:
        _record_mcp_rbac_decision(config, None, "stigmerig_resources_read", role, "deny", reason)
        return _jsonrpc_error(req_id, -32001, f"Airgap violation: {reason}")
    uri = params.get("uri") if isinstance(params, Mapping) else None
    if uri != COMPANION_APP_URI:
        return _jsonrpc_error(req_id, -32002, f"Resource not found: {uri}")
    _record_mcp_rbac_decision(config, None, "stigmerig_resources_read", role, "allow", "allowed")
    try:
        html = load_companion_html()
    except FileNotFoundError as exc:
        return _jsonrpc_error(req_id, -32603, str(exc))
    return _jsonrpc_result(
        req_id,
        {"contents": [{"uri": COMPANION_APP_URI, "mimeType": COMPANION_APP_MIME, "text": html}]},
    )


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid JSON constant: {token}")


def _is_valid_req_id(req_id: Any) -> bool:
    return isinstance(req_id, str) or (isinstance(req_id, int) and not isinstance(req_id, bool))


def handle_jsonrpc_message(
    raw_line: str,
    config: GuardConfig,
    *,
    session_id: str,
    default_timeout: int = 30,
    runner: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None,
    surface: str = "full",
) -> Optional[dict[str, Any]]:
    """Parse and dispatch one JSON-RPC 2.0 request line; return None for notifications."""
    _validate_surface(surface)
    try:
        msg = json.loads(raw_line, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        return _jsonrpc_error(None, -32700, f"Parse error: {exc}")
    except RecursionError:
        return _jsonrpc_error(None, -32600, "JSON nesting depth exceeded")

    if not isinstance(msg, Mapping) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request")

    method = msg["method"]
    if "id" not in msg:
        return None
    req_id = msg["id"]
    if not _is_valid_req_id(req_id):
        return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request id")

    if method == "initialize":
        params = msg.get("params")
        client_ver = params.get("protocolVersion") if isinstance(params, Mapping) else None
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": negotiate_protocol_version(client_ver),
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": {"name": "stigmerig", "version": __version__},
            },
        )
    if method == "ping":
        return _jsonrpc_result(req_id, {})
    if method == "resources/list":
        return _handle_resources_list(req_id, config)
    if method == "resources/read":
        return _handle_resources_read(req_id, msg.get("params"), config)
    if method == "tools/list":
        return _handle_tools_list(req_id, config, surface)
    if method == "tools/call":
        ctx = _CallContext(
            session_id=session_id,
            default_timeout=default_timeout,
            runner=runner,
            surface=surface,
        )
        return _execute_tool_call(req_id, msg.get("params"), config, ctx)
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def _drain_oversized_line(in_stream: Any, max_bytes: int, newline: Any) -> None:
    while True:
        chunk = in_stream.readline(max_bytes)
        if not chunk or chunk.endswith(newline):
            break


def _read_bounded_line(in_stream: Any, max_bytes: int = MAX_INPUT_BYTES) -> tuple[str, bool]:
    """Read one stdio line up to max_bytes, draining oversized lines to newline or EOF."""
    raw = in_stream.readline(max_bytes + 1)
    if raw == "" or raw == b"":
        return "", False
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > max_bytes:
            if not raw.endswith(b"\n"):
                _drain_oversized_line(in_stream, max_bytes, b"\n")
            return "", True
        return raw.decode("utf-8"), False
    if len(raw) <= max_bytes:
        return raw, False
    if not raw.endswith("\n"):
        _drain_oversized_line(in_stream, max_bytes, "\n")
    return "", True


def _write_jsonrpc(out_stream: Any, payload: Mapping[str, Any]) -> None:
    out_stream.write(json.dumps(payload, separators=(",", ":")) + "\n")
    out_stream.flush()


def _register_sigterm_flush(stats_buffer: _RbacStatsBuffer) -> tuple[bool, Any]:
    """Register best-effort SIGTERM flush on main thread; return (registered, prev_handler)."""
    if threading.current_thread() is not threading.main_thread() or not hasattr(signal, "SIGTERM"):
        return False, None
    try:
        prev = signal.getsignal(signal.SIGTERM)
        if prev == signal.SIG_IGN:
            return False, None

        def _on_sigterm(signum: int, frame: Any) -> None:
            stats_buffer.flush(blocking=False)
            if callable(prev):
                prev(signum, frame)
                return
            raise SystemExit(128 + signum)

        signal.signal(signal.SIGTERM, _on_sigterm)
        return True, prev
    except (ValueError, OSError):
        return False, None


def _restore_sigterm(registered: bool, prev: Any) -> None:
    if not registered:
        return
    try:
        signal.signal(signal.SIGTERM, prev)
    except (ValueError, OSError):
        return


def _stdio_serve_loop(
    config: GuardConfig,
    session_id: str,
    default_timeout: int,
    surface: str,
    streams: tuple[Any, Any, Any],
) -> None:
    in_stream, out_stream, err_stream = streams
    while True:
        try:
            raw_line, oversized = _read_bounded_line(in_stream)
        except UnicodeDecodeError:
            _write_jsonrpc(out_stream, _jsonrpc_error(None, -32700, "Invalid UTF-8 encoding"))
            continue
        if oversized:
            _write_jsonrpc(out_stream, _jsonrpc_error(None, -32600, "Request exceeds maximum line size"))
            continue
        if raw_line == "":
            break
        if not raw_line.strip():
            continue
        try:
            response = handle_jsonrpc_message(
                raw_line,
                config,
                session_id=session_id,
                default_timeout=default_timeout,
                surface=surface,
            )
        except Exception as exc:  # pragma: no cover - defensive loop guard
            print(f"[stigmerig-mcp] Internal error: {exc}", file=err_stream, flush=True)
            continue
        if response is not None:
            _write_jsonrpc(out_stream, response)


def run_stdio_server(
    config: GuardConfig,
    *,
    default_timeout: int = 30,
    surface: str = "full",
    stdin: Any = None,
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    """Run line-delimited JSON-RPC 2.0 MCP loop over stdio until EOF."""
    _validate_surface(surface)
    in_stream = getattr(sys.stdin, "buffer", sys.stdin) if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr

    if stdout is None and hasattr(out_stream, "reconfigure"):
        out_stream.reconfigure(encoding="utf-8")

    session_id = f"mcp-{uuid.uuid4().hex[:12]}"
    session_cache = _McpSessionCache()
    stats_buffer = _RbacStatsBuffer(session_cache=session_cache)
    cache_token = _ACTIVE_SESSION_CACHE.set(session_cache)
    stats_token = _ACTIVE_STATS_BUFFER.set(stats_buffer)
    sig_registered, prev_sigterm = _register_sigterm_flush(stats_buffer)
    try:
        _stdio_serve_loop(config, session_id, default_timeout, surface, (in_stream, out_stream, err_stream))
    finally:
        _restore_sigterm(sig_registered, prev_sigterm)
        stats_buffer.flush()
        _ACTIVE_STATS_BUFFER.reset(stats_token)
        _ACTIVE_SESSION_CACHE.reset(cache_token)
        session_cache.close_all()
    return 0


def run_mcp_command(args: argparse.Namespace) -> int:
    """Entry point invoked by `stigmerig mcp` CLI subcommand."""
    root = getattr(args, "root", ".")
    allow_rigs = getattr(args, "allow_rig", None) or ()
    timeout = int(getattr(args, "timeout", 30))
    surface = _validate_surface(str(getattr(args, "surface", "full")))
    if timeout <= 0:
        raise ValueError("--timeout must be a positive integer")
    config = load_guard_config(root, allow_rigs=allow_rigs)
    return run_stdio_server(config, default_timeout=timeout, surface=surface)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Standalone CLI entry point for `python -m stigmerig.mcp_server`."""
    parser = argparse.ArgumentParser(prog="stigmerig-mcp", description="StigmeRig stdio MCP server")
    parser.add_argument("--root", default=".", help="Containment root directory")
    parser.add_argument("--allow-rig", action="append", default=None, help="Repeatable allowed relative rig_dir")
    parser.add_argument("--timeout", type=int, default=30, help="Default subprocess timeout in seconds")
    parser.add_argument("--surface", choices=VALID_SURFACES, default="full", help="Tool exposure surface (full or compact 4-router)")
    args = parser.parse_args(argv)
    return run_mcp_command(args)


if __name__ == "__main__":
    raise SystemExit(main())
