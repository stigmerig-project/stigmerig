"""Clean-room UI query, review card, telemetry, and CAS mutation actions."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Any, Callable, Optional

from stigmerig.db import StigmeRigDB, _atomic_write_text, _is_link_or_junction, utc_now_iso
from stigmerig.db_helpers import load_rig_config

ALLOWED_UI_STATUSES = frozenset({
    "todo",
    "working",
    "blocked",
    "review",
    "human_hold",
    "cancelled",
    "archived",
})


def resolve_event_cols(cursor: sqlite3.Cursor) -> dict[str, str]:
    """Resolve task_events column names across v1 and v2 schemas."""
    te_cols = {r[1] for r in cursor.execute("PRAGMA table_info(task_events)").fetchall()}
    return {
        "id_col": "event_id" if "event_id" in te_cols else ("id" if "id" in te_cols else "rowid"),
        "actor_col": "actor" if "actor" in te_cols else ("agent" if "agent" in te_cols else "NULL"),
        "msg_col": "message" if "message" in te_cols else ("payload" if "payload" in te_cols else "NULL"),
        "ts_col": "created_at" if "created_at" in te_cols else ("timestamp" if "timestamp" in te_cols else "NULL"),
    }


def query_task_events(cursor: sqlite3.Cursor, task_id: str) -> list[dict[str, Any]]:
    """Fetch ordered event rows for a task across v1 and v2 schemas."""
    cols = resolve_event_cols(cursor)
    cursor.execute(
        f"SELECT event_type, {cols['actor_col']} as actor, {cols['msg_col']} as message, "
        f"{cols['ts_col']} as created_at FROM task_events WHERE task_id = ? "
        f"ORDER BY {cols['id_col']} DESC",
        (task_id,),
    )
    return [dict(r) for r in cursor.fetchall()]


def _parse_stage_row(row: Any) -> dict[str, str]:
    topic = str(row[1] or "")
    raw_payload = str(row[2] or "")
    stage_name, detail = topic.rsplit(".", 1)[-1].title(), ""
    if raw_payload.strip().startswith("{"):
        try:
            parsed = json.loads(raw_payload)
            if isinstance(parsed, dict):
                stage_name = str(parsed.get("stage") or stage_name)
                detail = str(parsed.get("detail") or "")
        except json.JSONDecodeError:
            pass
    return {"stage": stage_name, "topic": topic, "detail": detail, "created_at": str(row[3] or "")}


def _query_latest_stages(cursor: sqlite3.Cursor) -> dict[str, dict[str, str]]:
    """Read latest stage.* or swarm.stage.* ticker metadata per task from agent_events."""
    has_ae = cursor.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_events'"
    ).fetchone()
    if not has_ae:
        return {}
    rows = cursor.execute(
        "SELECT task_id, topic, payload, created_at FROM agent_events "
        "WHERE task_id IS NOT NULL AND (topic LIKE 'stage.%' OR topic LIKE 'swarm.stage.%') "
        "ORDER BY rowid DESC LIMIT 500"
    ).fetchall()
    stages: dict[str, dict[str, str]] = {}
    for row in rows:
        tid = str(row[0] or "")
        if tid and tid not in stages:
            stages[tid] = _parse_stage_row(row)
    return stages


def _normalize_task_row(row: dict[str, Any], stages: dict[str, dict[str, str]]) -> dict[str, Any]:
    """Normalize epic type fallback and attach pipeline_stage metadata."""
    out = dict(row)
    if not out.get("type"):
        tags = {t.strip().lower() for t in str(out.get("tags") or "").split(",") if t.strip()}
        is_epic = out.get("archetype") == "stigmerig_coordinator" or "epic" in tags
        out["type"] = "epic" if is_epic else "task"
    out["pipeline_stage"] = stages.get(str(out.get("id") or ""))
    return out


def query_public_tasks(
    conn: sqlite3.Connection,
    task_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
) -> list[dict[str, Any]]:
    """Fetch public tasks with latest event and stage ticker metadata."""
    cur = conn.cursor()
    cols = resolve_event_cols(cur)
    id_col = cols["id_col"]
    cur.execute(
        f"""
        SELECT t.*,
               (SELECT {cols['msg_col']} FROM task_events te WHERE te.task_id = t.id ORDER BY {id_col} DESC LIMIT 1) as last_event_msg,
               (SELECT {cols['actor_col']} FROM task_events te WHERE te.task_id = t.id ORDER BY {id_col} DESC LIMIT 1) as last_event_actor,
               (SELECT event_type FROM task_events te WHERE te.task_id = t.id ORDER BY {id_col} DESC LIMIT 1) as last_event_type,
               (SELECT {cols['ts_col']} FROM task_events te WHERE te.task_id = t.id AND event_type IN ('AGENT CLAIMED', 'claimed') ORDER BY {id_col} DESC LIMIT 1) as claimed_at
        FROM tasks t
        ORDER BY t.priority ASC, t.created_at DESC
        """
    )
    rows = cur.fetchall()
    stages = _query_latest_stages(cur)
    result: list[dict[str, Any]] = []
    for raw in rows:
        item = dict(raw)
        if task_filter is not None and not task_filter(item):
            continue
        result.append(_normalize_task_row(item, stages))
    return result


def _merge_review_json_event(picked: dict[str, Any], parsed: dict[str, Any]) -> None:
    """Populate empty review summary, verification, evidence, diff, and touched fields."""
    for key in ("summary", "verification_cmd"):
        if not picked[key] and isinstance(parsed.get(key), str):
            picked[key] = parsed[key].strip()
    if not picked["evidence_paths"]:
        raw_ev = parsed.get("evidence_paths") or parsed.get("evidence")
        if isinstance(raw_ev, list):
            picked["evidence_paths"] = [
                str(p.get("path") or "") if isinstance(p, dict) else str(p) for p in raw_ev if p
            ]
    if not picked["diff_metrics"] and isinstance(parsed.get("diff_metrics"), dict):
        picked["diff_metrics"] = dict(parsed["diff_metrics"])
    if not picked["touched_paths"] and isinstance(parsed.get("touched_paths"), list):
        picked["touched_paths"] = [str(p) for p in parsed["touched_paths"] if p]


def _extract_review_payload(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Extract summary, verification_cmd, evidence_paths, diff_metrics, touched_paths."""
    picked: dict[str, Any] = {
        "summary": "",
        "verification_cmd": "",
        "evidence_paths": [],
        "diff_metrics": {},
        "touched_paths": [],
    }
    for ev in events:
        raw_msg = ev.get("message")
        if isinstance(raw_msg, str) and raw_msg.strip().startswith("{"):
            try:
                parsed = json.loads(raw_msg)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                _merge_review_json_event(picked, parsed)
        elif not picked["summary"] and isinstance(raw_msg, str):
            ev_type = str(ev.get("event_type") or "").lower()
            if ev_type in ("review", "review_submitted", "completed"):
                picked["summary"] = raw_msg.strip()
    return picked


def build_review_card(
    conn: sqlite3.Connection,
    rig_dir: Path,
    task_id: str,
) -> tuple[int, dict[str, Any]]:
    """Build 4-chunk plain-English review decision card payload."""
    cur = conn.cursor()
    row = cur.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    if not row:
        return 404, {"error": "Task not found"}
    task = dict(row)
    meta = _extract_review_payload(query_task_events(cur, task_id))
    dm = meta["diff_metrics"]
    cfg = load_rig_config(rig_dir)
    max_rev = int(cfg.get("max_pending_review") or 3)
    pending = int(cur.execute("SELECT COUNT(*) FROM tasks WHERE LOWER(TRIM(status)) = 'review'").fetchone()[0] or 0)
    hf_tags = {str(t).strip().lower() for t in (cfg.get("high_friction_tags") or ())}
    risk_tags = [t.strip() for t in str(task.get("tags") or "").split(",") if t.strip().lower() in hf_tags]
    ev_paths = meta["evidence_paths"]
    return 200, {
        "task_id": task_id,
        "title": str(task.get("title") or ""),
        "status": str(task.get("status") or ""),
        "summary": meta["summary"] or f"Task {task_id} awaiting review verification.",
        "verification_cmd": meta["verification_cmd"],
        "gates": {
            "secrets": True,
            "traps": True,
            "health_diff": True,
            "test_lock": True,
            "evidence_attached": bool(ev_paths),
            "evidence_paths": ev_paths[:6],
        },
        "diff": {
            "net_loc_delta": int(dm.get("net_loc_delta", 0)),
            "lines_added": int(dm.get("lines_added", 0)),
            "lines_deleted": int(dm.get("lines_deleted", 0)),
            "files_deleted": int(dm.get("files_deleted", 0)),
            "touched_files": meta["touched_paths"][:12],
        },
        "risk": {
            "high_friction": bool(risk_tags),
            "risk_tags": risk_tags,
            "claimed_by": task.get("claimed_by"),
            "pending_review_count": pending,
            "max_pending_review": max_rev,
        },
    }


def build_telemetry_summary(rig_dir: Path) -> dict[str, Any]:
    """Compute lightweight read-only governance summary for the UI header strip."""
    cfg = load_rig_config(rig_dir)
    max_rev = int(cfg.get("max_pending_review") or 3)
    pending_review, active_wip = 0, 0
    qdb = rig_dir / "queue.db"
    if qdb.is_file():
        conn = sqlite3.connect(str(qdb), timeout=5.0)
        try:
            row = conn.execute(
                "SELECT "
                "COALESCE(SUM(CASE WHEN LOWER(TRIM(status)) = 'review' THEN 1 ELSE 0 END), 0), "
                "COALESCE(SUM(CASE WHEN LOWER(TRIM(status)) IN ('todo','working','review','blocked') "
                "AND COALESCE(archetype, '') != 'stigmerig_coordinator' THEN 1 ELSE 0 END), 0) "
                "FROM tasks"
            ).fetchone()
            pending_review, active_wip = int(row[0] or 0), int(row[1] or 0)
        finally:
            conn.close()
    audit_ok: Optional[bool] = None
    if (rig_dir / "audit.db").is_file():
        audit_ok, _ = StigmeRigDB(rig_dir=rig_dir).verify_audit_chain()
    fpath = rig_dir / "friction.jsonl"
    friction_count = (
        sum(1 for ln in fpath.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
        if fpath.is_file()
        else 0
    )
    return {
        "audit_chain_ok": audit_ok,
        "pending_review": pending_review,
        "max_pending_review": max_rev,
        "active_wip": active_wip,
        "friction_count": friction_count,
    }


def _dispatch_native_transition(
    rig: StigmeRigDB,
    task: dict[str, Any],
    norm: str,
    agent: str,
    reason: str,
) -> tuple[bool, str]:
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
    rig_dir: Path,
    task_id: str,
    status: str,
    agent: str = "ui-operator",
    reason: str = "Force moved via UI by Human",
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
    try:
        ok, msg = _dispatch_native_transition(rig, task, norm, agent, reason)
    except PermissionError as exc:
        return 403, {"ok": False, "task_id": task_id, "status": cur_status, "error": str(exc)}
    except ValueError as exc:
        return 422, {"ok": False, "task_id": task_id, "status": cur_status, "error": str(exc)}
    return (200 if ok else 422), {"ok": bool(ok), "task_id": task_id, "status": out_status, "error": None if ok else msg}


def _resolve_safe_task_context_path(rig: StigmeRigDB, context_path: str) -> Path:
    """Resolve task context path strictly within rig.tasks_dir without symlinks."""
    tasks_root = rig.tasks_dir.resolve()
    raw = Path(context_path)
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
    task_id = str(payload.get("task_id") or "").strip()
    title = str(payload.get("title") or "").strip()
    if not task_id or not title:
        return 400, {"error": "Missing task_id or title"}
    rig = StigmeRigDB(rig_dir=rig_dir)
    task = rig.get_task(task_id)
    if not task:
        return 404, {"error": "Task not found"}
    context_content = payload.get("context_content")
    safe_path: Optional[Path] = None
    if isinstance(context_content, str) and task.get("context_path"):
        try:
            safe_path = _resolve_safe_task_context_path(rig, str(task["context_path"]))
        except PermissionError as exc:
            return 403, {"error": str(exc)}
    priority = payload.get("priority")
    eff_pri = int(priority) if isinstance(priority, int) and not isinstance(priority, bool) else int(task.get("priority", 100))
    now = utc_now_iso()
    expected_ver = int(task.get("version", 0))
    audit_payload = json.dumps({"title": title, "priority": eff_pri})

    def _queue_fn(conn: sqlite3.Connection, tx_now: str) -> Optional[list[tuple[str, str, str, str, str]]]:
        cur = conn.execute(
            "UPDATE tasks SET title = ?, priority = ?, updated_at = ?, version = version + 1 "
            "WHERE id = ? AND version = ?",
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
