"""Clean-room CAS mutation actions for StigmeRig UI backend."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Any, Callable, Optional

from stigmerig.db import StigmeRigDB, _atomic_write_text, _is_link_or_junction, utc_now_iso

ALLOWED_UI_STATUSES = frozenset({"todo", "working", "blocked", "review", "human_hold", "cancelled", "archived"})


def _dispatch_native_transition(rig: StigmeRigDB, task: dict[str, Any], norm: str, agent: str, reason: str) -> tuple[bool, str]:
    """Route validated non-done UI status transition to StigmeRigDB."""
    task_id = str(task["id"])
    if norm == "working":
        ok = bool(rig.claim_task(task_id, agent, ignore_backpressure=True))
        return ok, "" if ok else "CLAIM_REJECTED"
    if norm == "review":
        if task.get("status") == "todo":
            rig.claim_task(task_id, agent, ignore_backpressure=True)
        return rig.submit_for_review(task_id, agent, summary=reason)
    if norm == "blocked":
        ok = bool(rig.fail_task(task_id, agent, reason))
        return ok, "" if ok else "FAIL_TASK_REJECTED"
    if norm == "human_hold":
        return rig.transition_status(task_id, "blocked", agent, reason, extra_tag="human-hold")
    return rig.transition_status(task_id, norm, agent, reason)


def apply_ui_status_transition(
    rig_dir: Path, task_id: str, status: str, agent: str = "ui-operator",
    reason: str = "Force moved via UI by Human", *,
    dispatch_fn: Optional[Callable[[StigmeRigDB, dict[str, Any], str, str, str], tuple[bool, str]]] = None,
) -> tuple[int, dict[str, Any]]:
    """Transition a standalone StigmeRigDB task using native StigmeRigDB gates."""
    norm = "cancelled" if status.strip().lower() == "canceled" else status.strip().lower()
    if norm == "done":
        return 403, {"error": "Task completion requires CLI WORM audit handoff"}
    if norm not in ALLOWED_UI_STATUSES:
        return 400, {"error": f"Invalid status: {status}"}
    rig = StigmeRigDB(rig_dir=rig_dir)
    task = rig.get_task(task_id)
    if not task:
        return 404, {"error": "Task not found"}
    cur_status = str(task.get("status") or "").strip().lower()
    if cur_status in ("done", "cancelled", "archived"):
        return 403, {"ok": False, "task_id": task_id, "status": cur_status, "error": f"Cannot transition terminal task from {cur_status!r}"}
    out_status = "blocked" if norm == "human_hold" else norm
    runner = dispatch_fn if dispatch_fn is not None else _dispatch_native_transition
    try:
        ok, msg = runner(rig, task, norm, agent, reason)
    except PermissionError as exc:
        return 403, {"ok": False, "task_id": task_id, "status": cur_status, "error": str(exc)}
    except ValueError as exc:
        return 422, {"ok": False, "task_id": task_id, "status": cur_status, "error": str(exc)}
    return (200 if ok else 422), {"ok": bool(ok), "task_id": task_id, "status": out_status, "error": None if ok else msg}


def _resolve_safe_task_context_path(rig: StigmeRigDB, context_path: str) -> Path:
    """Resolve task context path strictly within rig.tasks_dir without symlinks."""
    tasks_root, raw = rig.tasks_dir.resolve(), Path(context_path)
    if raw.is_absolute():
        cand = raw
    else:
        rel_rig = rig.rig_dir.parent / context_path
        cand = rel_rig if rel_rig.resolve().is_relative_to(tasks_root) else (tasks_root / context_path)
    if _is_link_or_junction(cand):
        raise PermissionError("Context symlink escapes tasks directory")
    resolved = cand.resolve()
    if not resolved.is_relative_to(tasks_root):
        raise PermissionError("Context path traversal forbidden")
    return resolved


def apply_ui_task_edit(rig_dir: Path, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    """Apply metadata and context.md edit to a standalone StigmeRigDB task."""
    task_id, title = str(payload.get("task_id") or "").strip(), str(payload.get("title") or "").strip()
    if not task_id or not title:
        return 400, {"error": "Missing task_id or title"}
    rig = StigmeRigDB(rig_dir=rig_dir)
    task = rig.get_task(task_id)
    if not task:
        return 404, {"error": "Task not found"}
    context_content, safe_path = payload.get("context_content"), None
    if isinstance(context_content, str) and task.get("context_path"):
        try:
            safe_path = _resolve_safe_task_context_path(rig, str(task["context_path"]))
        except PermissionError as exc:
            return 403, {"error": str(exc)}
    priority = payload.get("priority")
    eff_pri = int(priority) if isinstance(priority, int) and not isinstance(priority, bool) else int(task.get("priority", 100))
    now, expected_ver = utc_now_iso(), int(task.get("version", 0))
    audit_payload = json.dumps({"title": title, "priority": eff_pri})

    def _queue_fn(conn: sqlite3.Connection, tx_now: str) -> Optional[list[tuple[str, str, str, str, str]]]:
        cur = conn.execute(
            "UPDATE tasks SET title = ?, priority = ?, updated_at = ?, version = version + 1 WHERE id = ? AND version = ?",
            (title, eff_pri, tx_now, task_id, expected_ver),
        )
        if cur.rowcount != 1:
            return None
        conn.execute(
            "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, ?, ?, ?, ?)",
            (task_id, "HUMAN EDITED", "Human", json.dumps({"reason": "Edited metadata via UI"}), tx_now),
        )
        return [(task_id, "task_edited", "Human", "verified", audit_payload)]

    ok, _ = rig._run_coupled_queue_audit_tx(_queue_fn, now=now)
    if not ok:
        return 422, {"error": "CAS_CONFLICT"}
    if safe_path is not None and isinstance(context_content, str):
        _atomic_write_text(safe_path, context_content)
    return 200, {"success": True}


def apply_ui_needs_you_resolve(
    rig_dir: Path, data: dict[str, Any], *,
    default_scope_fn: Optional[Callable[[StigmeRigDB, str], str]] = None,
) -> tuple[int, dict[str, Any]]:
    """Resolve an active Needs You item via StigmeRigDB with verified principal and SoD checks."""
    task_id = str(data.get("task_id") or "").strip()
    if not task_id:
        return 400, {"error": "Missing task_id"}
    rig = StigmeRigDB(rig_dir=rig_dir)
    if not rig.get_task(task_id):
        return 404, {"error": "Task not found"}
    fallback_scope = default_scope_fn(rig, task_id) if default_scope_fn is not None else f"task:{task_id}"
    scope_glob = str(data.get("scope_glob") or "").strip() or fallback_scope
    disposition = str(data.get("disposition") or "approve_once").strip()
    decision_class = str(data.get("decision_class") or "general").strip() or "general"
    rationale = str(data.get("rationale") or "Resolved via Needs You UI").strip() or "Resolved via Needs You UI"
    principal = str(data.get("principal") or "human:operator").strip()
    try:
        res = rig.record_escalation_resolution(
            task_id=task_id, scope_glob=scope_glob, disposition=disposition,
            principal=principal, decision_class=decision_class, rationale=rationale,
        )
    except PermissionError as exc:
        return 403, {"ok": False, "task_id": task_id, "error": str(exc)}
    except ValueError as exc:
        return 400, {"ok": False, "task_id": task_id, "error": str(exc)}
    return 200, res
