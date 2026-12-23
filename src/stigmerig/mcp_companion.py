"""Native SEP-1865 MCP App companion resource loader and non-CLI tool bridge."""

from __future__ import annotations

from importlib import resources
import json
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

from stigmerig.db import _is_link_or_junction
from stigmerig.ui_actions import (
    _dir_has_sentinel_ci_local,
    apply_ui_needs_you_resolve,
    build_needs_you_queue,
    build_press_payload,
)
from stigmerig.ui_federation import open_readonly_sqlite

COMPANION_APP_URI = "ui://stigmerig/companion.html"
COMPANION_APP_MIME = "text/html;profile=mcp-app"

COMPANION_TOOL_SPECS: dict[str, dict[str, Any]] = {
    "open_stigmerig_companion": {
        "name": "open_stigmerig_companion",
        "title": "StigmeRig Companion",
        "description": "Open the interactive StigmeRig companion panel.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rig_dir": {"type": "string", "description": "Repo-relative .stigmerig directory"},
                "view": {"type": "string", "enum": ["needs", "press"]},
                "repo": {"type": "string"},
            },
            "additionalProperties": False,
        },
        "_meta": {
            "ui": {
                "resourceUri": COMPANION_APP_URI,
                "visibility": ["model", "app"],
            },
            "com.google.antigravity/ui": {
                "entrypoints": [
                    {"type": "aux_pane", "title": "StigmeRig"},
                    {"type": "global", "title": "StigmeRig"},
                ]
            },
        },
    },
    "companion_state": {
        "name": "companion_state",
        "description": "Read-only companion snapshot (Needs You, summary, projects).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rig_dir": {"type": "string"},
                "repo": {"type": "string"},
                "ensure_ui": {"type": "boolean"},
                "open_browser": {"type": "boolean"},
                "restart_if_stale": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    "companion_resolve": {
        "name": "companion_resolve",
        "description": "Resolve a Needs You item while preserving WORM Done and SoD guards.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rig_dir": {"type": "string"},
                "task_id": {"type": "string"},
                "disposition": {"type": "string"},
                "rationale": {"type": "string"},
            },
            "required": ["task_id", "disposition", "rationale"],
            "additionalProperties": False,
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    "companion_get_context": {
        "name": "companion_get_context",
        "description": "Read task Context.md safely inside the tasks directory.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rig_dir": {"type": "string"},
                "task_id": {"type": "string"},
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
    "companion_press": {
        "name": "companion_press",
        "description": "Read-only 3-tier Press digest payload for companion reader.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rig_dir": {"type": "string"},
                "scope": {"type": "string", "enum": ["front_page", "journal", "post"]},
                "id": {"type": "string"},
            },
            "required": ["scope"],
            "additionalProperties": False,
        },
        "_meta": {"ui": {"visibility": ["app"]}},
    },
}


def list_companion_tool_definitions(
    allowed_predicate: Optional[Callable[[str], bool]] = None,
) -> list[dict[str, Any]]:
    """Return SEP-1865 companion tool definitions filtered by RBAC predicate."""
    out: list[dict[str, Any]] = []
    for name, spec in COMPANION_TOOL_SPECS.items():
        if allowed_predicate is None or allowed_predicate(name):
            out.append(dict(spec))
    return out


def load_companion_html() -> str:
    """Load the pre-built offline companion.html asset from package data."""
    try:
        asset = resources.files("stigmerig").joinpath("ui", "companion", "companion.html")
        return asset.read_text(encoding="utf-8")
    except (FileNotFoundError, OSError, ModuleNotFoundError) as exc:
        raise FileNotFoundError("Bundled companion.html asset missing") from exc


def _has_sentinel_ancestor(path: Path) -> bool:
    return any(_dir_has_sentinel_ci_local(node) for node in (path, *path.parents))


def _ensure_safe_rig(resolved_rig: Path) -> None:
    if _is_link_or_junction(resolved_rig):
        raise PermissionError("Companion rig_dir must not be a symlink or junction")
    if _has_sentinel_ancestor(resolved_rig):
        raise PermissionError("Sentinel-protected rig is airgapped")


def _build_state_payload(resolved_rig: Path) -> dict[str, Any]:
    qdb = resolved_rig / "queue.db"
    if not qdb.is_file() or _is_link_or_junction(qdb):
        return {"needs_you": [], "summary": {"total": 0}, "projects": [], "theme_hint": "auto"}
    conn = open_readonly_sqlite(qdb)
    try:
        ny = build_needs_you_queue(conn, resolved_rig)
        total = int(conn.execute("SELECT COUNT(*) FROM tasks").fetchone()[0])
    finally:
        conn.close()
    name = resolved_rig.parent.name or "project"
    return {
        "needs_you": list(ny.get("items") or []),
        "summary": {"total": total, "needs_you_count": int(ny.get("count") or 0)},
        "projects": [{"id": name.lower(), "name": name, "task_count": total}],
        "theme_hint": "auto",
    }


def _read_task_context(resolved_rig: Path, task_id: str) -> dict[str, Any]:
    qdb = resolved_rig / "queue.db"
    if not qdb.is_file() or _is_link_or_junction(qdb):
        return {"task_id": task_id, "title": task_id, "context_content": ""}
    conn = open_readonly_sqlite(qdb)
    try:
        row = conn.execute("SELECT title, context_path FROM tasks WHERE id = ?", (task_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        return {"task_id": task_id, "title": task_id, "context_content": ""}
    tasks_dir = (resolved_rig / "tasks").resolve()
    rel = str(row["context_path"] or "")
    content = ""
    if rel:
        cand = Path(rel) if Path(rel).is_absolute() else (resolved_rig.parent / rel)
        if not _is_link_or_junction(cand):
            resolved = cand.resolve()
            if resolved.is_relative_to(tasks_dir) and resolved.is_file():
                content = resolved.read_text(encoding="utf-8")
    return {"task_id": task_id, "title": str(row["title"] or task_id), "context_content": content}


def _compact_press_journal(entry: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "epic_id": str(entry.get("epic_id") or entry.get("id") or ""),
        "title": str(entry.get("title") or ""),
        "counts": dict(entry.get("counts") or {}),
        "open_follow_ups": list(entry.get("open_follow_ups") or ())[:5],
        "friction_notes": list(entry.get("friction_notes") or ())[:5],
    }


def _compact_press_post(entry: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "task_id": str(entry.get("task_id") or entry.get("id") or ""),
        "parent_id": entry.get("parent_id"),
        "title": str(entry.get("title") or ""),
        "status": str(entry.get("status") or ""),
        "wait_state": str(entry.get("wait_state") or ""),
        "summary": str(entry.get("summary") or "")[:400],
        "audit_hash": entry.get("audit_hash"),
    }


def _compact_press_payload(scope: str, body: Mapping[str, Any], resolved_rig: Path) -> dict[str, Any]:
    if scope == "front_page":
        raw_journals = list(body.get("journals") or ())
        compact_journals = [_compact_press_journal(j) for j in raw_journals[:16] if isinstance(j, Mapping)]
        extra = max(0, len(raw_journals) - len(compact_journals))
        return {
            "tier": "front_page",
            "repo_id": body.get("repo_id"),
            "headline_counts": dict(body.get("headline_counts") or {}),
            "budget_status": body.get("budget_status"),
            "journals": compact_journals,
            "truncated_epics": int(body.get("truncated_epics") or 0) + extra,
        }
    if scope == "journal":
        raw_posts = list(body.get("posts") or body.get("entries") or ())
        return {
            "tier": "journal",
            "repo_id": body.get("repo_id"),
            "epic_id": body.get("epic_id"),
            "title": body.get("title"),
            "counts": dict(body.get("counts") or {}),
            "posts": [_compact_press_post(p) for p in raw_posts[:24] if isinstance(p, Mapping)],
        }
    tid = str(body.get("task_id") or "").strip()
    ctx = _read_task_context(resolved_rig, tid).get("context_content", "") if tid else ""
    return {
        "tier": "post",
        "repo_id": body.get("repo_id"),
        "task_id": tid,
        "parent_id": body.get("parent_id"),
        "title": body.get("title"),
        "status": body.get("status"),
        "summary": body.get("summary"),
        "tradeoffs": list(body.get("tradeoffs") or ()),
        "audit_hash": body.get("audit_hash"),
        "markdown": str(body.get("markdown") or "")[:4000],
        "context_content": str(ctx)[:12000],
    }


def _read_press_payload(resolved_rig: Path, arguments: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
    scope = str(arguments.get("scope") or "front_page").strip().lower()
    if scope not in ("front_page", "journal", "post"):
        return 400, {"error": f"Invalid press scope: {scope}"}
    qdb = resolved_rig / "queue.db"
    if not qdb.is_file() or _is_link_or_junction(qdb):
        return 200, {"tier": scope, "journals": [], "posts": [], "entries": []}
    conn = open_readonly_sqlite(qdb)
    try:
        code, body = build_press_payload(conn, resolved_rig, scope=scope, target_id=arguments.get("id"))
    finally:
        conn.close()
    if code == 200 and isinstance(body, Mapping):
        return 200, _compact_press_payload(scope, body, resolved_rig)
    return code, body


def _resolve_companion_ui_status(resolved_rig: Path, arguments: Mapping[str, Any]) -> dict[str, Any]:
    from stigmerig.ui_lifecycle import _open_ui_browser, ensure_ui_running, get_ui_status

    if bool(arguments.get("ensure_ui")):
        res = ensure_ui_running(
            resolved_rig,
            auto_port=True,
            restart_if_stale=bool(arguments.get("restart_if_stale", True)),
        )
        if res.get("ok") and bool(arguments.get("open_browser")) and res.get("url"):
            _open_ui_browser(str(res["url"]), app_window=False)
        return {
            "ui_url": res.get("url"),
            "ui_running": bool(res.get("ok")),
            "ui_error": res.get("error"),
        }
    st = get_ui_status(resolved_rig)
    return {
        "ui_url": st.get("url") if st.get("running") else None,
        "ui_running": bool(st.get("running")),
    }


def dispatch_companion_tool(
    tool_name: str,
    arguments: Mapping[str, Any],
    resolved_rig: Path,
) -> tuple[int, str]:
    """Execute one SEP-1865 companion tool safely against resolved_rig."""
    _ensure_safe_rig(resolved_rig)
    if tool_name in ("open_stigmerig_companion", "companion_state"):
        state = _build_state_payload(resolved_rig)
        state.update(_resolve_companion_ui_status(resolved_rig, arguments))
        return 0, json.dumps(state)
    if tool_name == "companion_resolve":
        payload = {
            "task_id": str(arguments.get("task_id") or "").strip(),
            "disposition": str(arguments.get("disposition") or "").strip(),
            "rationale": str(arguments.get("rationale") or "").strip(),
            "actor": "human:companion",
        }
        code, body = apply_ui_needs_you_resolve(resolved_rig, payload)
        return (0 if code == 200 else 1), json.dumps(body)
    if tool_name == "companion_get_context":
        tid = str(arguments.get("task_id") or "").strip()
        if not tid:
            return 1, json.dumps({"error": "Missing task_id"})
        return 0, json.dumps(_read_task_context(resolved_rig, tid))
    if tool_name == "companion_press":
        code, body = _read_press_payload(resolved_rig, arguments)
        return (0 if code == 200 else 1), json.dumps(body)
    return 1, json.dumps({"error": f"Unknown companion tool: {tool_name}"})
