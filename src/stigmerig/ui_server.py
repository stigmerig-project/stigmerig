"""Clean-room stdlib loopback HTTP/SSE server for StigmeRig Kanban UI."""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass, field
import datetime
import hashlib
import hmac
import http.server
import json
import logging
import os
from pathlib import Path
import secrets
import socketserver
import sqlite3
import sys
import threading
import time
from typing import Any, Callable, Mapping, Optional, Sequence
import urllib.parse

from stigmerig import __version__
from stigmerig.db import StigmeRigDB, _is_link_or_junction
from stigmerig.db_helpers import load_rig_config, resolve_rig_dir
from stigmerig.ui_actions import (
    _dir_has_sentinel_ci_local,
    apply_ui_needs_you_resolve,
    apply_ui_status_transition,
    apply_ui_task_edit,
    build_bundle_payload,
    build_doctor_payload,
    build_needs_you_queue,
    build_nist_report_payload,
    build_policy_payload,
    build_press_payload,
    build_review_card,
    build_telemetry_summary,
    query_public_activity,
    query_public_tasks,
    query_task_events,
    resolve_event_cols,
)
from stigmerig.ui_federation import (
    build_epics_payload,
    build_projects_payload,
    validate_federate_rig_dir,
)

logger = logging.getLogger(__name__)
DEFAULT_UI_PORT = 8765
MAX_POST_BODY_BYTES = 1_048_576
MAX_CUSTOM_THEME_BYTES = 262_144
_SSE_TICKET_TTL_SEC = 30.0
_MAX_SSE_TICKETS = 64
_MAX_SSE_CLIENTS = 16
_SSE_SLOTS = threading.BoundedSemaphore(_MAX_SSE_CLIENTS)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_NO_CACHE_EXTS = (".html", ".js", ".css", ".json")
_CODE_CHECK_TTL_SEC = 2.0
_CSP_POLICY = (
    "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; "
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'"
)


def compute_ui_build_id(ui_dir: Path) -> str:
    """Compute a fast deterministic build hash over UI .html/.js/.css metadata."""
    hasher = hashlib.sha256(f"ui:{__version__}|".encode("utf-8"))
    if ui_dir.is_dir():
        files = sorted(
            (p for p in ui_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".html", ".js", ".css")),
            key=lambda p: p.relative_to(ui_dir).as_posix(),
        )
        for path in files:
            try:
                st = path.stat()
                rel = path.relative_to(ui_dir).as_posix()
                hasher.update(f"{rel}|{st.st_size}|{st.st_mtime_ns}\n".encode("utf-8"))
            except OSError:
                continue
    return hasher.hexdigest()[:16]


def compute_code_build_id() -> str:
    """Compute a fast deterministic build hash over stigmerig *.py metadata."""
    pkg_dir = Path(__file__).resolve().parent
    hasher = hashlib.sha256(f"py:{__version__}|".encode("utf-8"))
    for path in sorted(pkg_dir.glob("*.py"), key=lambda p: p.name):
        try:
            st = path.stat()
            hasher.update(f"{path.name}|{st.st_size}|{st.st_mtime_ns}\n".encode("utf-8"))
        except OSError:
            continue
    return hasher.hexdigest()[:16]


def _cached_restart_required(server_build_id: str, cache: dict[str, Any]) -> bool:
    """Return True if on-disk Python sources changed since server start (2s TTL cache)."""
    if not server_build_id:
        return False
    now = time.monotonic()
    last_ts = float(cache.get("code_checked_at") or 0.0)
    if (now - last_ts) < _CODE_CHECK_TTL_SEC and "restart_required" in cache:
        return bool(cache["restart_required"])
    dirty = compute_code_build_id() != server_build_id
    cache["code_checked_at"] = now
    cache["restart_required"] = dirty
    return dirty


@dataclass
class ServerHooks:
    """Optional extension hooks for workspace airgap and adapter integration."""

    task_filter: Optional[Callable[[dict[str, Any]], bool]] = None
    event_filter: Optional[Callable[[dict[str, Any]], bool]] = None
    allow_context_task: Optional[Callable[[dict[str, Any]], tuple[bool, str]]] = None
    extra_get_handlers: Mapping[str, Callable[[Any, Any], None]] = field(default_factory=dict)
    db_factory: Optional[Callable[[Path], sqlite3.Connection]] = None
    status_mover: Optional[Callable[[str, str, str, str], tuple[int, str]]] = None
    resolve_context_path: Optional[Callable[[Optional[str]], Optional[Path]]] = None
    snapshot_hook: Optional[Callable[[sqlite3.Connection], dict[str, Any]]] = None
    federated_snapshot: Optional[Callable[[], dict[str, Any]]] = None
    federate_rigs: tuple[Path, ...] = ()
    custom_theme_path: Optional[Path] = None
    ui_dir: Optional[Path] = None


def resolve_ui_dir(hooks: Optional[ServerHooks] = None) -> Path:
    """Resolve static UI directory from hooks override or bundled package dir."""
    if hooks is not None and hooks.ui_dir is not None:
        return Path(hooks.ui_dir)
    return Path(__file__).resolve().parent / "ui"


def is_loopback_hdr_url(hdr_val: str, expected_port: int) -> bool:
    """Validate Origin or Referer URL uses http loopback and matches server port."""
    try:
        parsed = urllib.parse.urlparse(hdr_val)
    except Exception:
        return False
    host = (parsed.hostname or "").lower()
    if (parsed.scheme or "").lower() != "http" or host not in _LOOPBACK_HOSTS:
        return False
    try:
        eff_port = parsed.port if parsed.port is not None else 80
    except ValueError:
        return False
    return eff_port == expected_port


def _open_readonly_or_rw_conn(rig_dir: Path, hooks: Optional[ServerHooks]) -> sqlite3.Connection:
    if hooks is not None and hooks.db_factory is not None:
        return hooks.db_factory(rig_dir)
    qdb = rig_dir / "queue.db"
    if not qdb.is_file():
        StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False)
    conn = sqlite3.connect(str(qdb), timeout=5.0)
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.row_factory = sqlite3.Row
    return conn


def _load_cached_rig_policy(rig_dir: Path, cache: dict[str, Any]) -> dict[str, Any]:
    """Read rig.json policy with mtime caching to avoid repeated disk parses."""
    cfg_path = rig_dir / "rig.json"
    try:
        mtime = cfg_path.stat().st_mtime_ns if cfg_path.is_file() else -1
    except OSError:
        mtime = -1
    if cache.get("mtime") == mtime and isinstance(cache.get("policy"), dict):
        return cache["policy"]
    cfg = load_rig_config(rig_dir)
    policy = {
        "max_pending_review": int(cfg.get("max_pending_review") or 3),
        "high_friction_tags": tuple(cfg.get("high_friction_tags") or ()),
        "high_friction_globs": tuple(cfg.get("high_friction_globs") or ()),
    }
    cache["mtime"] = mtime
    cache["policy"] = policy
    return policy


_EVENT_MAX_ID_QUERIES: dict[str, str] = {
    "id": "SELECT COALESCE(MAX(id), 0) FROM task_events",
    "event_id": "SELECT COALESCE(MAX(event_id), 0) FROM task_events",
    "rowid": "SELECT COALESCE(MAX(rowid), 0) FROM task_events",
}


def compute_oversight_etag(
    conn: sqlite3.Connection,
    rig_dir: Path,
    hooks: Optional[ServerHooks],
    query_key: str = "",
) -> str:
    """Compute weak ETag over queue, events, escalation_precedents, rig.json mtime, and task_filter."""
    cur = conn.cursor()
    cols = resolve_event_cols(cur)
    ev_max = cur.execute(_EVENT_MAX_ID_QUERIES.get(cols["id_col"], _EVENT_MAX_ID_QUERIES["rowid"])).fetchone()[0]
    upd_max = cur.execute("SELECT COALESCE(MAX(updated_at), '') FROM tasks").fetchone()[0]
    esc_max = 0
    if cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='escalation_precedents'").fetchone():
        esc_max = cur.execute("SELECT COALESCE(MAX(rowid), 0) FROM escalation_precedents").fetchone()[0]
    cfg_path = rig_dir / "rig.json"
    try:
        rig_mtime = cfg_path.stat().st_mtime_ns if cfg_path.is_file() else -1
    except OSError:
        rig_mtime = -1
    tf = getattr(hooks, "task_filter", None)
    ef = getattr(hooks, "event_filter", None)
    filter_id = f"{getattr(tf, '__module__', '')}.{getattr(tf, '__qualname__', '')}" if tf is not None else "none"
    ef_id = f"{getattr(ef, '__module__', '')}.{getattr(ef, '__qualname__', '')}" if ef is not None else "none"
    raw = f"{ev_max}|{upd_max}|{esc_max}|{rig_mtime}|{filter_id}|{ef_id}|{query_key}"
    return f'W/"{hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]}"'


def compute_board_snapshot(
    conn: sqlite3.Connection,
    rig_dir: Path,
    policy_cache: dict[str, Any],
    *,
    ui_dir: Optional[Path] = None,
    server_build_id: str = "",
    started_at: str = "",
) -> dict[str, Any]:
    """Compute a hashed queue, event, and build-stamp snapshot for SSE delta detection."""
    cur = conn.cursor()
    row = cur.execute(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN LOWER(TRIM(status)) = 'review' THEN 1 ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN LOWER(TRIM(status)) = 'blocked' AND LOWER(COALESCE(tags, '')) LIKE '%human-hold%' THEN 1 ELSE 0 END), 0), "
        "COALESCE(MAX(updated_at), ''), COALESCE(SUM(version), 0) FROM tasks"
    ).fetchone()
    total, pending_rev, wh_cnt, max_upd, sum_ver = (
        int(row[0] or 0), int(row[1] or 0), int(row[2] or 0), str(row[3] or ""), int(row[4] or 0)
    )
    cols = resolve_event_cols(cur)
    ev_max = cur.execute(_EVENT_MAX_ID_QUERIES.get(cols["id_col"], _EVENT_MAX_ID_QUERIES["rowid"])).fetchone()[0]
    esc_max = 0
    if cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='escalation_precedents'").fetchone():
        esc_max = cur.execute("SELECT COALESCE(MAX(rowid), 0) FROM escalation_precedents").fetchone()[0]
    ae_cnt, ae_max = 0, 0
    if cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_events'").fetchone():
        ae_row = cur.execute("SELECT COUNT(*), COALESCE(MAX(rowid), 0) FROM agent_events").fetchone()
        ae_cnt, ae_max = int(ae_row[0] or 0), int(ae_row[1] or 0)
    policy = _load_cached_rig_policy(rig_dir, policy_cache)
    ui_build_id = compute_ui_build_id(ui_dir or resolve_ui_dir())
    restart_req = _cached_restart_required(server_build_id, policy_cache)
    digest_raw = f"{total}|{pending_rev}|{wh_cnt}|{max_upd}|{sum_ver}|{ev_max}|{esc_max}|{ae_cnt}|{ae_max}|{ui_build_id}|{int(restart_req)}"
    digest = hashlib.sha256(digest_raw.encode("utf-8")).hexdigest()[:16]
    return {
        "version": digest,
        "total_tasks": total,
        "pending_review": pending_rev,
        "waiting_human_count": wh_cnt,
        "max_pending_review": policy["max_pending_review"],
        "agent_events_seq": ae_max,
        "ui_build_id": ui_build_id,
        "server_build_id": server_build_id,
        "app_version": __version__,
        "started_at": started_at,
        "restart_required": restart_req,
    }


def _resolve_standalone_context_path(rig_dir: Path, context_path: Optional[str]) -> Optional[Path]:
    if not context_path:
        return None
    tasks_dir = (rig_dir / "tasks").resolve()
    raw = Path(context_path)
    cand = raw if raw.is_absolute() else (rig_dir.parent / context_path)
    if not cand.resolve().is_relative_to(tasks_dir):
        cand = tasks_dir / context_path
    if _is_link_or_junction(cand):
        raise PermissionError("Context symlink escapes tasks directory")
    resolved = cand.resolve()
    if not resolved.is_relative_to(tasks_dir):
        raise PermissionError(f"Context path traversal forbidden: {context_path}")
    return resolved


class StigmeRigUIHandler(http.server.SimpleHTTPRequestHandler):
    """HTTP and SSE request handler for the StigmeRig Kanban UI."""

    hooks: Optional[ServerHooks] = None
    timeout = 10

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        srv = args[2] if len(args) >= 3 else kwargs.get("server")
        eff_hooks = getattr(srv, "hooks", None) or getattr(self.__class__, "hooks", None)
        super().__init__(*args, directory=str(resolve_ui_dir(eff_hooks)), **kwargs)

    def _maybe_send_no_cache(self) -> None:
        raw_path = urllib.parse.urlparse(getattr(self, "path", "") or "").path.lower()
        if raw_path != "/" and not raw_path.endswith(_NO_CACHE_EXTS):
            return
        buf = getattr(self, "_headers_buffer", ()) or ()
        if not any(b"cache-control:" in line.lower() for line in buf):
            self.send_header("Cache-Control", "no-cache")

    def end_headers(self) -> None:
        self._maybe_send_no_cache()
        self.send_header("Content-Security-Policy", _CSP_POLICY)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        try:
            logger.debug(format, *args)
        except (OSError, ValueError, TypeError):
            return

    def _hooks(self) -> ServerHooks:
        srv = getattr(self, "server", None)
        return getattr(srv, "hooks", None) or getattr(self.__class__, "hooks", None) or ServerHooks()

    def _rig_dir(self) -> Path:
        srv = getattr(self, "server", None)
        rd = getattr(srv, "rig_dir", None)
        return Path(rd) if rd is not None else resolve_rig_dir()

    def _expected_port(self) -> int:
        srv = getattr(self, "server", None)
        port = getattr(srv, "server_port", None)
        if port is None and isinstance(getattr(srv, "server_address", None), tuple) and len(srv.server_address) >= 2:
            port = srv.server_address[1]
        return int(port or DEFAULT_UI_PORT)

    def _is_cross_site_fetch(self) -> bool:
        """Return True if browser explicitly labeled request Sec-Fetch-Site: cross-site."""
        return (self.headers.get("Sec-Fetch-Site") or "").strip().lower() == "cross-site"

    def _check_loopback_origin(self, require_origin: bool = False) -> bool:
        expected_port = self._expected_port()
        host_hdr = (self.headers.get("Host") or "").strip()
        if not host_hdr:
            return False
        try:
            parsed_host = urllib.parse.urlparse(f"http://{host_hdr}")
            host_name = (parsed_host.hostname or "").lower()
            host_port = parsed_host.port if parsed_host.port is not None else 80
        except ValueError:
            return False
        if host_name not in _LOOPBACK_HOSTS or host_port != expected_port:
            return False
        seen_origin = False
        for hdr in ("Origin", "Referer"):
            val = self.headers.get(hdr)
            if val is not None:
                seen_origin = True
                if not is_loopback_hdr_url(val, expected_port):
                    return False
        if require_origin:
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if not seen_origin or ctype != "application/json":
                return False
        return True

    def _check_csrf(self) -> bool:
        expected = getattr(getattr(self, "server", None), "csrf_token", None)
        if not expected:
            return False
        provided = self.headers.get("X-CSRF-Token") or ""
        return bool(provided) and hmac.compare_digest(str(provided), str(expected))

    def _send_json(self, status_code: int, payload: Any, *, etag: Optional[str] = None) -> None:
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        if etag is not None:
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", "no-cache")
        else:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode("utf-8"))

    def _etag_matches(self, etag: str) -> bool:
        hdr = (self.headers.get("If-None-Match") or "").strip()
        if not hdr:
            return False
        if hdr == "*":
            return True
        norm = etag[2:] if etag.startswith("W/") else etag
        for part in hdr.split(","):
            tok = part.strip()
            tok_norm = tok[2:] if tok.startswith("W/") else tok
            if tok == etag or tok_norm == norm:
                return True
        return False

    def _send_304(self, etag: str) -> None:
        self.send_response(304)
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()

    def _read_bounded_json(self) -> Optional[dict[str, Any]]:
        try:
            content_length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            content_length = -1
        if content_length < 0:
            self._send_json(400, {"error": "Invalid Content-Length header"})
            return None
        if content_length > MAX_POST_BODY_BYTES:
            self._send_json(413, {"error": f"Payload exceeds {MAX_POST_BODY_BYTES} bytes"})
            return None
        try:
            parsed = json.loads(self.rfile.read(content_length).decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": "Invalid JSON body"})
            return None
        if not isinstance(parsed, dict):
            self._send_json(400, {"error": "Expected JSON object body"})
            return None
        return parsed

    def _allow_task(self, row: dict[str, Any]) -> tuple[bool, str]:
        hooks = self._hooks()
        if hooks.allow_context_task is not None:
            return hooks.allow_context_task(row)
        return True, ""

    def _build_stamp_fields(self) -> dict[str, Any]:
        srv = getattr(self, "server", None)
        srv_build_id = str(getattr(srv, "server_build_id", "") or "")
        cache = getattr(srv, "_code_check_cache", None)
        now = time.monotonic()
        if isinstance(cache, dict) and (now - float(cache.get("ui_checked_at") or 0.0)) < _CODE_CHECK_TTL_SEC and "ui_build_id" in cache:
            ui_build_id = str(cache["ui_build_id"])
        else:
            ui_build_id = compute_ui_build_id(resolve_ui_dir(self._hooks()))
            if isinstance(cache, dict):
                cache["ui_checked_at"] = now
                cache["ui_build_id"] = ui_build_id
        restart_req = _cached_restart_required(srv_build_id, cache) if isinstance(cache, dict) else False
        return {
            "ui_build_id": ui_build_id,
            "server_build_id": srv_build_id,
            "started_at": getattr(srv, "started_at", ""),
            "restart_required": restart_req,
        }

    def _handle_health(self) -> None:
        import os

        rig_dir = self._rig_dir()
        stamp = self._build_stamp_fields()
        self._send_json(200, {
            "ok": True,
            "app": "stigmerig-ui",
            "version": __version__,
            "pid": os.getpid(),
            "rig_dir": str(rig_dir),
            "repo_name": rig_dir.parent.name,
            **stamp,
        })

    def _handle_session(self) -> None:
        rig_dir = self._rig_dir()
        hooks = self._hooks()
        srv = getattr(self, "server", None)
        theme_p = hooks.custom_theme_path or (rig_dir / "ui-theme.css")
        stamp = self._build_stamp_fields()
        self._send_json(200, {
            "csrf_token": str(getattr(srv, "csrf_token", "") or ""),
            "rig_dir": str(rig_dir),
            "repo_name": rig_dir.parent.name,
            "version": __version__,
            **stamp,
            "capabilities": {
                "agents": "/api/agents" in (hooks.extra_get_handlers or {}),
                "custom_theme": theme_p.is_file() and not _is_link_or_junction(theme_p),
                "epics_infer_from_tags": True,
                "self_restart": bool(getattr(srv, "control_token_file", None)),
            },
        })

    def _handle_custom_theme(self) -> None:
        hooks = self._hooks()
        theme_p = hooks.custom_theme_path or (self._rig_dir() / "ui-theme.css")
        body = "/* no custom theme */\n"
        if theme_p.is_file() and not _is_link_or_junction(theme_p):
            try:
                if theme_p.stat().st_size <= MAX_CUSTOM_THEME_BYTES:
                    body = theme_p.read_text(encoding="utf-8")
            except OSError:
                body = "/* custom theme unavailable */\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/css; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def _handle_get_task_context(self, parsed: urllib.parse.ParseResult) -> None:
        task_id = urllib.parse.parse_qs(parsed.query).get("task_id", [None])[0]
        if not task_id:
            self._send_json(400, {"error": "Missing task_id"})
            return
        rig_dir, hooks = self._rig_dir(), self._hooks()
        with contextlib.closing(_open_readonly_or_rw_conn(rig_dir, hooks)) as conn:
            cur = conn.cursor()
            row = cur.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if not row:
                self._send_json(404, {"error": "Task not found"})
                return
            task = dict(row)
            ok, msg = self._allow_task(task)
            if not ok:
                self._send_json(403, {"error": msg})
                return
            content = ""
            if task.get("context_path"):
                try:
                    resolver = hooks.resolve_context_path or (lambda p: _resolve_standalone_context_path(rig_dir, p))
                    safe_p = resolver(task["context_path"])
                except PermissionError:
                    self._send_json(403, {"error": "Context path traversal forbidden"})
                    return
                if safe_p and safe_p.is_file():
                    content = safe_p.read_text(encoding="utf-8")
            events = query_task_events(cur, task_id)
            self._send_json(200, {
                "task_id": task_id,
                "title": task.get("title"),
                "priority": task.get("priority"),
                "context_content": content,
                "events": events,
            })

    def _handle_get_review_card(self, parsed: urllib.parse.ParseResult) -> None:
        raw_id = parsed.path[len("/api/review-card/"):].strip("/")
        task_id = urllib.parse.unquote(raw_id)
        if not task_id:
            self._send_json(400, {"error": "Missing task_id"})
            return
        rig_dir, hooks = self._rig_dir(), self._hooks()
        with contextlib.closing(_open_readonly_or_rw_conn(rig_dir, hooks)) as conn:
            row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if not row:
                self._send_json(404, {"error": "Task not found"})
                return
            ok, msg = self._allow_task(dict(row))
            if not ok:
                self._send_json(403, {"error": msg})
                return
            code, payload = build_review_card(conn, rig_dir, task_id)
        self._send_json(code, payload)

    def _check_sse_token(self, parsed: urllib.parse.ParseResult) -> bool:
        qs = urllib.parse.parse_qs(parsed.query)
        ticket = qs.get("ticket", [""])[0]
        if not ticket:
            return False
        consume = getattr(getattr(self, "server", None), "consume_sse_ticket", None)
        return bool(consume) and bool(consume(str(ticket)))

    def _handle_events_stream(self, parsed: urllib.parse.ParseResult) -> None:
        if not self._check_sse_token(parsed):
            self._send_json(403, {"error": "Invalid or expired SSE ticket"})
            return
        if not _SSE_SLOTS.acquire(blocking=False):
            self._send_json(503, {"error": "SSE connection limit reached"})
            return
        try:
            once = "1" in urllib.parse.parse_qs(parsed.query).get("once", ())
            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close" if once else "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self._stream_sse_loop(once)
        except (BrokenPipeError, ConnectionResetError, OSError, ValueError):
            return
        finally:
            _SSE_SLOTS.release()

    def _collect_sse_snapshot(self, conn: sqlite3.Connection, policy_cache: dict[str, Any]) -> dict[str, Any]:
        rig_dir, hooks = self._rig_dir(), self._hooks()
        srv = getattr(self, "server", None)
        ui_dir = resolve_ui_dir(hooks)
        srv_build_id = str(getattr(srv, "server_build_id", "") or "")
        started_at = str(getattr(srv, "started_at", "") or "")
        if not hooks.snapshot_hook:
            return compute_board_snapshot(
                conn, rig_dir, policy_cache, ui_dir=ui_dir, server_build_id=srv_build_id, started_at=started_at
            )
        snap = dict(hooks.snapshot_hook(conn))
        ui_build_id = compute_ui_build_id(ui_dir)
        restart_req = _cached_restart_required(srv_build_id, policy_cache)
        snap.update({
            "ui_build_id": ui_build_id,
            "server_build_id": srv_build_id,
            "app_version": __version__,
            "started_at": started_at,
            "restart_required": restart_req,
        })
        base_ver = str(snap.get("version") or "")
        snap["version"] = hashlib.sha256(f"{base_ver}|{ui_build_id}|{int(restart_req)}".encode("utf-8")).hexdigest()[:16]
        return snap

    def _stream_sse_loop(self, once: bool) -> None:
        rig_dir, hooks = self._rig_dir(), self._hooks()
        policy_cache: dict[str, Any] = {}
        last_ver: Optional[str] = None
        last_ping = time.monotonic()
        while True:
            with contextlib.closing(_open_readonly_or_rw_conn(rig_dir, hooks)) as conn:
                snap = self._collect_sse_snapshot(conn, policy_cache)
            if last_ver is None or snap["version"] != last_ver:
                ev_name = "sync" if last_ver is None else "delta"
                self.wfile.write(f"event: {ev_name}\ndata: {json.dumps(snap)}\n\n".encode("utf-8"))
                self.wfile.flush()
                last_ver = snap["version"]
                last_ping = time.monotonic()
                if once:
                    return
            elif time.monotonic() - last_ping >= 15.0:
                self.wfile.write(b": keepalive\n\n")
                self.wfile.flush()
                last_ping = time.monotonic()
            time.sleep(0.5)

    def _handle_get_needs_you(self) -> None:
        rig_dir, hooks = self._rig_dir(), self._hooks()
        min_bucket = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M")
        with contextlib.closing(_open_readonly_or_rw_conn(rig_dir, hooks)) as conn:
            etag = compute_oversight_etag(conn, rig_dir, hooks, f"needs-you|{min_bucket}")
            if self._etag_matches(etag):
                self._send_304(etag)
                return
            payload = build_needs_you_queue(conn, rig_dir, hooks.task_filter, event_filter=hooks.event_filter)
        self._send_json(200, payload, etag=etag)

    def _parse_activity_params(self, parsed: urllib.parse.ParseResult) -> tuple[Optional[int], Optional[str], Optional[str]]:
        qs = urllib.parse.parse_qs(parsed.query)
        raw_limit = (qs.get("limit") or ["60"])[0].strip()
        try:
            limit = int(raw_limit)
        except ValueError:
            return None, None, f"Invalid limit: {raw_limit}"
        if limit < 1 or limit > 200:
            return None, None, "limit must be between 1 and 200"
        raw_since = (qs.get("since") or [""])[0].strip()
        if not raw_since:
            return limit, None, None
        norm_since = raw_since[:-1] + "+00:00" if raw_since.endswith(("Z", "z")) else raw_since
        try:
            datetime.datetime.fromisoformat(norm_since)
        except ValueError:
            return None, None, f"Invalid ISO-8601 since: {raw_since}"
        return limit, raw_since, None

    def _handle_get_activity(self, parsed: urllib.parse.ParseResult) -> None:
        if self._has_sentinel_ancestor():
            self._send_json(403, {"error": "Sentinel-protected rig is airgapped"})
            return
        limit, since, err = self._parse_activity_params(parsed)
        if err is not None or limit is None:
            self._send_json(400, {"error": err or "Invalid query parameters"})
            return
        hooks = self._hooks()
        with contextlib.closing(_open_readonly_or_rw_conn(self._rig_dir(), hooks)) as conn:
            items = query_public_activity(
                conn, hooks.task_filter, limit=limit, since=since, event_filter=hooks.event_filter
            )
        payload = {"ok": True, "items": items, "count": len(items)}
        etag = f'W/"{hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:24]}"'
        if self._etag_matches(etag):
            self._send_304(etag)
            return
        self._send_json(200, payload, etag=etag)

    def _handle_get_press(self, parsed: urllib.parse.ParseResult) -> None:
        qs = urllib.parse.parse_qs(parsed.query)
        scope = (qs.get("scope") or ["front_page"])[0].strip().lower()
        target_id = (qs.get("id") or [None])[0]
        if scope not in ("front_page", "journal", "post"):
            self._send_json(400, {"error": f"Invalid press scope: {scope}"})
            return
        rig_dir, hooks = self._rig_dir(), self._hooks()
        with contextlib.closing(_open_readonly_or_rw_conn(rig_dir, hooks)) as conn:
            if scope in ("journal", "post") and target_id:
                trow = conn.execute("SELECT * FROM tasks WHERE id = ?", (target_id,)).fetchone()
                if trow and hooks.task_filter is not None and not hooks.task_filter(dict(trow)):
                    self._send_json(403, {"error": "Personal task access forbidden over HTTP"})
                    return
            qkey = f"press|{scope}|{target_id or ''}"
            if scope == "front_page":
                qkey = f"{qkey}|{datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H')}"
            etag = compute_oversight_etag(conn, rig_dir, hooks, qkey)
            if self._etag_matches(etag):
                self._send_304(etag)
                return
            code, payload = build_press_payload(conn, rig_dir, scope=scope, target_id=target_id, task_filter=hooks.task_filter)
        self._send_json(code, payload, etag=etag if code == 200 else None)

    def _has_sentinel_ancestor(self) -> bool:
        rig_dir, srv = self._rig_dir(), getattr(self, "server", None)
        roots = [
            Path(p)
            for p in (getattr(srv, "_input_rig_dir", None), getattr(srv, "_raw_rig_dir", None), rig_dir)
            if p is not None
        ]
        seen: set[str] = set()
        for root in roots:
            for node in (root, *root.parents):
                key = str(node)
                if key in seen:
                    continue
                seen.add(key)
                if _dir_has_sentinel_ci_local(node):
                    return True
        return False

    def _handle_get_compliance_endpoint(self, parsed: urllib.parse.ParseResult, builder: Callable[[Path], tuple[int, dict[str, Any]]]) -> None:
        if parsed.query:
            self._send_json(400, {"error": "Query parameters not supported"})
            return
        if self._has_sentinel_ancestor():
            self._send_json(403, {"error": "Sentinel-protected rig is airgapped"})
            return
        code, payload = builder(self._rig_dir())
        self._send_json(code, payload)

    def _handle_get_telemetry_summary(self) -> None:
        if self._has_sentinel_ancestor():
            self._send_json(403, {"error": "Sentinel-protected rig is airgapped"})
            return
        self._send_json(200, build_telemetry_summary(self._rig_dir(), task_filter=self._hooks().task_filter))

    def _handle_get_projects(self) -> None:
        if self._has_sentinel_ancestor():
            self._send_json(403, {"error": "Sentinel-protected rig is airgapped"})
            return
        rig_dir, hooks = self._rig_dir(), self._hooks()
        fed_rigs = getattr(getattr(self, "server", None), "federate_rigs", ())
        payload = build_projects_payload(rig_dir, fed_rigs, task_filter=hooks.task_filter)
        etag = f'W/"{hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:24]}"'
        if self._etag_matches(etag):
            self._send_304(etag)
            return
        self._send_json(200, payload, etag=etag)

    def _handle_get_epics(self, parsed: urllib.parse.ParseResult) -> None:
        if self._has_sentinel_ancestor():
            self._send_json(403, {"error": "Sentinel-protected rig is airgapped"})
            return
        repo_filter = (urllib.parse.parse_qs(parsed.query).get("repo") or [""])[0].strip() or None
        rig_dir, hooks = self._rig_dir(), self._hooks()
        fed_rigs = getattr(getattr(self, "server", None), "federate_rigs", ())
        payload = build_epics_payload(rig_dir, fed_rigs, repo_filter=repo_filter, task_filter=hooks.task_filter)
        etag = f'W/"{hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:24]}"'
        if self._etag_matches(etag):
            self._send_304(etag)
            return
        self._send_json(200, payload, etag=etag)

    def _handle_post_sse_ticket(self) -> None:
        issue = getattr(getattr(self, "server", None), "issue_sse_ticket", None)
        if issue is None:
            self._send_json(500, {"error": "SSE ticket issuer unavailable"})
            return
        self._send_json(200, {"ticket": issue(), "ttl_sec": int(_SSE_TICKET_TTL_SEC)})

    def _dispatch_api_get(self, parsed: urllib.parse.ParseResult) -> bool:
        path = parsed.path
        hooks = self._hooks()
        if path in (hooks.extra_get_handlers or {}):
            hooks.extra_get_handlers[path](self, parsed)
            return True
        simple_routes: dict[str, Callable[[], None]] = {
            "/api/health": self._handle_health,
            "/api/session": self._handle_session,
            "/api/projects": self._handle_get_projects,
            "/api/telemetry/summary": self._handle_get_telemetry_summary,
            "/api/needs-you": self._handle_get_needs_you,
            "/api/custom-theme.css": self._handle_custom_theme,
            "/api/tasks": self._handle_get_tasks,
        }
        if handler := simple_routes.get(path):
            handler()
            return True
        if path == "/api/epics":
            self._handle_get_epics(parsed)
        elif path == "/api/activity":
            self._handle_get_activity(parsed)
        elif path in ("/api/doctor", "/api/nist-report", "/api/policy", "/api/bundle"):
            self._dispatch_compliance_get(parsed, path)
        elif path == "/api/press":
            self._handle_get_press(parsed)
        elif path == "/api/events/stream":
            self._handle_events_stream(parsed)
        elif path.startswith("/api/review-card/"):
            self._handle_get_review_card(parsed)
        elif path == "/api/tasks/context":
            self._handle_get_task_context(parsed)
        else:
            return False
        return True

    def _handle_get_tasks(self) -> None:
        hooks = self._hooks()
        with contextlib.closing(_open_readonly_or_rw_conn(self._rig_dir(), hooks)) as conn:
            self._send_json(200, query_public_tasks(conn, hooks.task_filter, event_filter=hooks.event_filter))

    def _dispatch_compliance_get(self, parsed: urllib.parse.ParseResult, path: str) -> None:
        srv = self.server
        builders = {
            "/api/doctor": build_doctor_payload,
            "/api/nist-report": build_nist_report_payload,
            "/api/policy": build_policy_payload,
            "/api/bundle": lambda rd: build_bundle_payload(
                rd,
                raw_rig_dir=getattr(srv, "_raw_rig_dir", None),
                input_rig_dir=getattr(srv, "_input_rig_dir", None),
            ),
        }
        self._handle_get_compliance_endpoint(parsed, builders[path])

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path.startswith("/api/") and self._is_cross_site_fetch():
            self._send_json(403, {"error": "Cross-site API request forbidden"})
            return
        if not self._check_loopback_origin():
            self._send_json(403, {"error": "Cross-origin request forbidden"})
            return
        if self._dispatch_api_get(parsed):
            return
        super().do_GET()

    def _handle_post_status(self, data: dict[str, Any]) -> None:
        task_id = str(data.get("task_id") or "").strip()
        new_status = str(data.get("status") or "").strip()
        if new_status.lower() == "canceled":
            new_status = "cancelled"
        if not task_id or not new_status:
            self._send_json(400, {"error": "Missing task_id or status"})
            return
        if new_status.lower() == "done":
            self._send_json(403, {"error": "Task completion requires CLI WORM audit handoff"})
            return
        rig_dir, hooks = self._rig_dir(), self._hooks()
        with contextlib.closing(_open_readonly_or_rw_conn(rig_dir, hooks)) as conn:
            row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if not row:
                self._send_json(404, {"error": "Task not found"})
                return
            ok, msg = self._allow_task(dict(row))
            if not ok:
                self._send_json(403, {"error": msg})
                return
        reason = str(data.get("reason") or "Force moved via UI by Human")
        agent = str(data.get("agent") or "ui-operator")
        if hooks.status_mover is not None:
            code, raw_body = hooks.status_mover(task_id, agent, new_status, reason)
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(raw_body.encode("utf-8"))
            return
        code, body = apply_ui_status_transition(rig_dir, task_id, new_status, agent, reason)
        self._send_json(code, body)

    def _handle_post_edit(self, data: dict[str, Any]) -> None:
        task_id = str(data.get("task_id") or "").strip()
        if not task_id or not str(data.get("title") or "").strip():
            self._send_json(400, {"error": "Missing task_id or title"})
            return
        rig_dir, hooks = self._rig_dir(), self._hooks()
        with contextlib.closing(_open_readonly_or_rw_conn(rig_dir, hooks)) as conn:
            row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if not row:
                self._send_json(404, {"error": "Task not found"})
                return
            ok, msg = self._allow_task(dict(row))
            if not ok:
                self._send_json(403, {"error": msg})
                return
        code, body = apply_ui_task_edit(rig_dir, data)
        self._send_json(code, body)

    def _handle_post_needs_you_resolve(self, data: dict[str, Any]) -> None:
        task_id = str(data.get("task_id") or "").strip()
        if not task_id:
            self._send_json(400, {"error": "Missing task_id"})
            return
        rig_dir, hooks = self._rig_dir(), self._hooks()
        with contextlib.closing(_open_readonly_or_rw_conn(rig_dir, hooks)) as conn:
            row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
            if not row:
                self._send_json(404, {"error": "Task not found"})
                return
            ok, msg = self._allow_task(dict(row))
            if not ok:
                self._send_json(403, {"error": msg})
                return
        code, body = apply_ui_needs_you_resolve(rig_dir, data)
        self._send_json(code, body)

    def _handle_post_shutdown(self) -> None:
        expected = getattr(getattr(self, "server", None), "control_token", None)
        provided = self.headers.get("X-Control-Token") or ""
        if not expected or not provided or not hmac.compare_digest(str(provided), str(expected)):
            self._send_json(403, {"error": "Invalid control token"})
            return
        self._send_json(200, {"ok": True, "shutting_down": True})
        srv = self.server
        threading.Thread(target=srv.shutdown, daemon=True).start()

    def _handle_post_restart(self) -> None:
        srv = self.server
        state_file = getattr(srv, "control_token_file", None)
        if not state_file:
            self._send_json(403, {"error": "Managed restart unavailable"})
            return
        self._send_json(200, {"ok": True, "restarting": True})
        threading.Thread(target=_perform_managed_restart, args=(srv,), daemon=True).start()

    def do_POST(self) -> None:
        if self._is_cross_site_fetch() or not self._check_loopback_origin(require_origin=True):
            self._send_json(403, {"error": "Cross-origin or non-JSON POST request forbidden"})
            return
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/shutdown":
            self._handle_post_shutdown()
            return
        if not self._check_csrf():
            self._send_json(403, {"error": "Invalid or missing X-CSRF-Token"})
            return
        data = self._read_bounded_json()
        if data is None:
            return
        if parsed.path in ("/api/tasks/status", "/api/tasks/move"):
            self._handle_post_status(data)
        elif parsed.path == "/api/tasks/edit":
            self._handle_post_edit(data)
        elif parsed.path == "/api/needs-you/resolve":
            self._handle_post_needs_you_resolve(data)
        elif parsed.path == "/api/sse-ticket":
            self._handle_post_sse_ticket()
        elif parsed.path == "/api/restart":
            self._handle_post_restart()
        else:
            self._send_json(404, {"error": "Unknown POST endpoint"})


def _perform_managed_restart(srv: Any) -> None:
    import subprocess

    port = int(srv.server_address[1])
    rig_dir = Path(srv.rig_dir)
    state_file = Path(srv.control_token_file)
    fed_rigs = tuple(getattr(srv, "federate_rigs", ()) or ())
    srv.shutdown()
    srv.server_close()
    exe = Path(sys.executable)
    if os.name == "nt" and exe.with_name("pythonw.exe").is_file():
        exe = exe.with_name("pythonw.exe")
    cmd = [
        str(exe), "-m", "stigmerig.ui_server",
        "--port", str(port),
        "--rig-dir", str(rig_dir),
        "--control-token-file", str(state_file),
    ]
    for fed in fed_rigs:
        cmd.extend(["--federate", str(fed)])
    src_root = str(Path(__file__).resolve().parent.parent)
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_root}{os.pathsep}{existing_pp}" if existing_pp else src_root
    with open(rig_dir / "ui.log", "a", encoding="utf-8") as log_fh:
        kwargs: dict[str, Any] = {
            "cwd": str(rig_dir.parent), "env": env,
            "stdin": subprocess.DEVNULL, "stdout": log_fh, "stderr": log_fh, "close_fds": True,
        }
        if os.name == "nt":
            kwargs["creationflags"] = 0x08000000 | 0x00000008 | 0x00000200
        else:
            kwargs["start_new_session"] = True
        subprocess.Popen(cmd, **kwargs)


class StigmeRigUIServer(socketserver.ThreadingTCPServer):
    """Loopback multi-threaded HTTP/SSE server for StigmeRig UI."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[http.server.BaseHTTPRequestHandler],
        *,
        rig_dir: Optional[Path] = None,
        hooks: Optional[ServerHooks] = None,
        csrf_token: Optional[str] = None,
        control_token: Optional[str] = None,
    ) -> None:
        bind_host = str(server_address[0]).strip().lower() if server_address else ""
        if bind_host not in _LOOPBACK_HOSTS:
            raise ValueError(f"Non-loopback UI bind host forbidden: {bind_host!r}")
        self._input_rig_dir: Optional[Path] = Path(rig_dir) if rig_dir else None
        self._raw_rig_dir: Optional[Path] = Path(os.path.abspath(str(rig_dir))) if rig_dir else None
        self.rig_dir = Path(rig_dir).resolve() if rig_dir else resolve_rig_dir()
        self.hooks = hooks
        raw_fed = getattr(hooks, "federate_rigs", ()) if hooks is not None else ()
        self.federate_rigs: tuple[Path, ...] = tuple(Path(p).resolve() for p in raw_fed)
        self.csrf_token = csrf_token if csrf_token is not None else secrets.token_urlsafe(24)
        self.control_token = control_token if control_token is not None else secrets.token_urlsafe(24)
        self.control_token_file: Optional[Path] = None
        self.server_build_id = compute_code_build_id()
        self._code_check_cache: dict[str, Any] = {}
        self._sse_tickets: dict[str, float] = {}
        self._sse_ticket_lock = threading.Lock()
        self.started_at = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        super().__init__(server_address, RequestHandlerClass)

    def issue_sse_ticket(self) -> str:
        """Issue a bounded single-use SSE stream ticket valid for 30 seconds."""
        now = time.monotonic()
        with self._sse_ticket_lock:
            expired = [tok for tok, exp in self._sse_tickets.items() if exp <= now]
            for tok in expired:
                self._sse_tickets.pop(tok, None)
            while len(self._sse_tickets) >= _MAX_SSE_TICKETS:
                oldest = next(iter(self._sse_tickets))
                self._sse_tickets.pop(oldest, None)
            ticket = secrets.token_urlsafe(24)
            self._sse_tickets[ticket] = now + _SSE_TICKET_TTL_SEC
            return ticket

    def consume_sse_ticket(self, ticket: str) -> bool:
        """Consume a single-use SSE stream ticket atomically if unexpired."""
        now = time.monotonic()
        with self._sse_ticket_lock:
            exp = self._sse_tickets.pop(ticket, None)
        return exp is not None and exp > now


def create_ui_server(
    rig_dir: Optional[Path] = None,
    port: int = DEFAULT_UI_PORT,
    *,
    hooks: Optional[ServerHooks] = None,
    control_token: Optional[str] = None,
    federate_rigs: Sequence[Path] = (),
    control_token_file: Optional[Path] = None,
) -> StigmeRigUIServer:
    """Create a bound loopback StigmeRigUIServer instance."""
    eff_hooks = hooks
    if federate_rigs:
        from dataclasses import replace

        base = hooks if hooks is not None else ServerHooks()
        merged = tuple(Path(p).resolve() for p in (*base.federate_rigs, *federate_rigs))
        eff_hooks = replace(base, federate_rigs=merged)
    srv = StigmeRigUIServer(
        ("127.0.0.1", int(port)),
        StigmeRigUIHandler,
        rig_dir=rig_dir,
        hooks=eff_hooks,
        control_token=control_token,
    )
    srv.control_token_file = Path(control_token_file).resolve() if control_token_file else None
    return srv


def run_ui_server(
    rig_dir: Optional[Path] = None,
    port: int = DEFAULT_UI_PORT,
    *,
    hooks: Optional[ServerHooks] = None,
    control_token: Optional[str] = None,
    federate_rigs: Sequence[Path] = (),
    control_token_file: Optional[Path] = None,
) -> None:
    """Serve StigmeRig Kanban UI forever on 127.0.0.1."""
    with create_ui_server(
        rig_dir=rig_dir,
        port=port,
        hooks=hooks,
        control_token=control_token,
        federate_rigs=federate_rigs,
        control_token_file=control_token_file,
    ) as httpd:
        bound_port = httpd.server_address[1]
        try:
            print(f"Serving StigmeRig UI at http://127.0.0.1:{bound_port}")
        except (OSError, ValueError):
            pass
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass


def _read_control_token(token_file: Optional[str]) -> Optional[str]:
    if not token_file:
        return None
    p = Path(token_file)
    if not p.is_file():
        return None
    try:
        from stigmerig.safe_io import read_regular_nonlink_json

        data = read_regular_nonlink_json(p)
        tok = data.get("control_token")
        return str(tok) if tok else None
    except (OSError, ValueError):
        return None


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Serve StigmeRig Kanban UI on loopback.")
    parser.add_argument("--port", type=int, default=DEFAULT_UI_PORT)
    parser.add_argument("--rig-dir", default=None)
    parser.add_argument("--control-token-file", default=None)
    parser.add_argument("--federate", action="append", default=[], help="Read-only federated .stigmerig directory")
    args = parser.parse_args(argv)
    rig_dir = Path(args.rig_dir).resolve() if args.rig_dir else resolve_rig_dir()
    fed_rigs = [validate_federate_rig_dir(p) for p in args.federate]
    run_ui_server(
        rig_dir=rig_dir,
        port=args.port,
        control_token=_read_control_token(args.control_token_file),
        federate_rigs=fed_rigs,
        control_token_file=Path(args.control_token_file) if args.control_token_file else None,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
