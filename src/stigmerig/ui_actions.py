"""Clean-room UI query, review card, telemetry, and CAS mutation actions."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Any, Callable, Optional

from stigmerig.db import StigmeRigDB, _atomic_write_text, _is_link_or_junction, utc_now_iso
from stigmerig.db_helpers import load_rig_config
from stigmerig.press import build_front_page_digest, build_journal_digest, build_post_digest
from stigmerig.rules import SCHEMA_VERSION, classify_wait_state, sanitize_repo_id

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


def _merge_review_receipt_fields(picked: dict[str, Any], parsed: dict[str, Any]) -> None:
    """Populate empty closure receipt fields from parsed event payload."""
    if not picked["tradeoffs"] and isinstance(parsed.get("tradeoffs"), list):
        picked["tradeoffs"] = [str(x).strip() for x in parsed["tradeoffs"] if str(x).strip()][:3]
    if picked["closure_reason"] is None and isinstance(parsed.get("closure_reason"), str):
        picked["closure_reason"] = parsed["closure_reason"].strip()
    if picked["gate_receipt"] is None and isinstance(parsed.get("gate_receipt"), dict):
        picked["gate_receipt"] = dict(parsed["gate_receipt"])


def _merge_review_json_event(picked: dict[str, Any], parsed: dict[str, Any]) -> None:
    """Populate empty review summary, verification, evidence, diff, touched, and receipt fields."""
    for key in ("summary", "verification_cmd"):
        if not picked[key] and isinstance(parsed.get(key), str):
            picked[key] = parsed[key].strip()
    if not picked["evidence_paths"]:
        raw_ev = parsed.get("evidence_paths") or parsed.get("evidence")
        if isinstance(raw_ev, list):
            picked["evidence_paths"] = [str(p.get("path") or "") if isinstance(p, dict) else str(p) for p in raw_ev if p]
    if not picked["diff_metrics"] and isinstance(parsed.get("diff_metrics"), dict):
        picked["diff_metrics"] = dict(parsed["diff_metrics"])
    if not picked["touched_paths"] and isinstance(parsed.get("touched_paths"), list):
        picked["touched_paths"] = [str(p) for p in parsed["touched_paths"] if p]
    _merge_review_receipt_fields(picked, parsed)


def _extract_review_payload(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Extract summary, verification_cmd, evidence_paths, diff_metrics, touched_paths, receipt."""
    picked: dict[str, Any] = {
        "summary": "",
        "verification_cmd": "",
        "evidence_paths": [],
        "diff_metrics": {},
        "touched_paths": [],
        "tradeoffs": [],
        "closure_reason": None,
        "gate_receipt": None,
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


def _count_visible_pending_review(
    cur: sqlite3.Cursor,
    task_filter: Optional[Callable[[dict[str, Any]], bool]],
) -> int:
    if task_filter is None:
        return int(cur.execute("SELECT COUNT(*) FROM tasks WHERE LOWER(TRIM(status)) = 'review'").fetchone()[0] or 0)
    return sum(
        1 for r in cur.execute("SELECT * FROM tasks WHERE LOWER(TRIM(status)) = 'review'").fetchall()
        if task_filter(dict(r))
    )


def build_review_card(
    conn: sqlite3.Connection,
    rig_dir: Path,
    task_id: str,
    task_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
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
    pending = _count_visible_pending_review(cur, task_filter)
    hf_tags = {str(t).strip().lower() for t in (cfg.get("high_friction_tags") or ())}
    risk_tags = [t.strip() for t in str(task.get("tags") or "").split(",") if t.strip().lower() in hf_tags]
    ev_paths = meta["evidence_paths"]
    gr = meta.get("gate_receipt") if isinstance(meta.get("gate_receipt"), dict) else {}
    tags_list = [t.strip() for t in str(task.get("tags") or "").split(",") if t.strip()]
    return 200, {
        "schema_version": SCHEMA_VERSION,
        "task_id": task_id,
        "title": str(task.get("title") or ""),
        "status": str(task.get("status") or ""),
        "wait_state": classify_wait_state(str(task.get("status") or ""), tags_list),
        "summary": meta["summary"] or f"Task {task_id} awaiting review verification.",
        "tradeoffs": meta["tradeoffs"],
        "closure_reason": meta["closure_reason"],
        "verification_cmd": meta["verification_cmd"],
        "gates": {
            "secrets": bool(gr.get("secrets", False)),
            "traps": bool(gr.get("traps", False)),
            "health_diff": bool(gr.get("health_diff", False)),
            "test_lock": bool(gr.get("test_lock", False)),
            "verified_source": str(gr.get("source") or "unverified"),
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


def _collect_queue_counts(qdb: Path, task_filter: Optional[Callable[[dict[str, Any]], bool]]) -> tuple[int, int, int]:
    """Count pending review, active WIP, and derived waiting_human rows respecting task_filter."""
    if not qdb.is_file():
        return 0, 0, 0
    conn = sqlite3.connect(str(qdb), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = [dict(r) for r in conn.execute("SELECT * FROM tasks").fetchall()]
    finally:
        conn.close()
    pending_rev, active_wip, waiting_human = 0, 0, 0
    for row in rows:
        if task_filter is not None and not task_filter(row):
            continue
        st = str(row.get("status") or "").strip().lower()
        arch = str(row.get("archetype") or "").strip()
        if st == "review":
            pending_rev += 1
        if st in ("todo", "working", "review", "blocked") and arch != "stigmerig_coordinator":
            active_wip += 1
        if st == "blocked":
            tags = [t.strip() for t in str(row.get("tags") or "").split(",") if t.strip()]
            if classify_wait_state(st, tags) == "waiting_human":
                waiting_human += 1
    return pending_rev, active_wip, waiting_human


def build_telemetry_summary(
    rig_dir: Path,
    task_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
) -> dict[str, Any]:
    """Compute lightweight read-only governance summary for the UI header strip."""
    cfg = load_rig_config(rig_dir)
    max_rev = int(cfg.get("max_pending_review") or 3)
    pending_review, active_wip, waiting_human = _collect_queue_counts(rig_dir / "queue.db", task_filter)
    audit_ok: Optional[bool] = None
    if (rig_dir / "audit.db").is_file():
        audit_ok, _ = StigmeRigDB(rig_dir=rig_dir).verify_audit_chain()
    fpath = rig_dir / "friction.jsonl"
    friction_count = (
        sum(1 for ln in fpath.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
        if fpath.is_file()
        else 0
    )
    urgency = "critical" if (waiting_human > 0 or pending_review >= max_rev) else ("elevated" if (friction_count > 0 and active_wip > 0) else "normal")
    return {
        "audit_chain_ok": audit_ok,
        "pending_review": pending_review,
        "max_pending_review": max_rev,
        "active_wip": active_wip,
        "waiting_human_count": waiting_human,
        "friction_count": friction_count,
        "context_urgency": urgency,
    }


def _suggested_cli_for_needs_you(task_id: str, card: dict[str, Any]) -> str:
    if card.get("wait_state") == "waiting_human":
        touched = (card.get("diff") or {}).get("touched_files") or []
        scope = touched[0] if touched else f"task:{task_id}"
        return f'stigmerig escalation resolve --task {task_id} --scope-glob "{scope}" --decision-class general --disposition approve_once --rationale "Verified" --principal human:operator'
    return f"stigmerig task approve --id {task_id} --verifier human:operator"


def build_needs_you_queue(
    conn: sqlite3.Connection,
    rig_dir: Path,
    task_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
) -> dict[str, Any]:
    """Build prioritized human triage queue (waiting_human, blocked, review) with airgap filtering."""
    visible = query_public_tasks(conn, task_filter)
    items: list[dict[str, Any]] = []
    wh_cnt, rev_cnt, blk_cnt = 0, 0, 0
    for row in visible:
        st = str(row.get("status") or "").strip().lower()
        if st not in ("review", "blocked"):
            continue
        tid = str(row.get("id") or "")
        _, card = build_review_card(conn, rig_dir, tid, task_filter=task_filter)
        card["suggested_cli"] = _suggested_cli_for_needs_you(tid, card)
        items.append(card)
        if card["wait_state"] == "waiting_human":
            wh_cnt += 1
        if st == "review":
            rev_cnt += 1
        else:
            blk_cnt += 1
    rank = {"waiting_human": 0, "stalled": 1, "review": 2}
    items.sort(key=lambda c: (rank.get(str(c.get("wait_state") or ""), 3), str(c.get("task_id") or "")))
    return {
        "schema_version": SCHEMA_VERSION,
        "count": len(items),
        "waiting_human_count": wh_cnt,
        "review_count": rev_cnt,
        "blocked_count": blk_cnt,
        "items": items,
    }


def _load_visible_press_data(
    conn: sqlite3.Connection,
    rig_dir: Path,
    visible_ids: set[str],
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    """Load task events and friction notes strictly scoped to visible_ids."""
    cols = resolve_event_cols(conn.cursor())
    events_by_task: dict[str, list[dict[str, Any]]] = {}
    for row in conn.execute(
        f"SELECT task_id, event_type, {cols['actor_col']} as actor, {cols['msg_col']} as payload, "
        f"{cols['ts_col']} as created_at FROM task_events ORDER BY {cols['id_col']} ASC"
    ).fetchall():
        d = dict(row)
        tid = str(d.get("task_id") or "")
        if tid in visible_ids:
            events_by_task.setdefault(tid, []).append(d)
    friction: list[dict[str, Any]] = []
    fpath = rig_dir / "friction.jsonl"
    if fpath.is_file():
        for ln in fpath.read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.strip().startswith("{"):
                try:
                    entry = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                if isinstance(entry, dict) and str(entry.get("task_id") or "") in visible_ids:
                    friction.append(entry)
    return events_by_task, friction


def _latest_task_audit_hash(rig_dir: Path, task_id: str) -> Optional[str]:
    if not (rig_dir / "audit.db").is_file():
        return None
    with StigmeRigDB(rig_dir=rig_dir).get_audit_conn() as aconn:
        arow = aconn.execute("SELECT entry_hash FROM audit_log WHERE task_id = ? ORDER BY id DESC LIMIT 1", (task_id,)).fetchone()
    return str(arow["entry_hash"]) if arow else None


def _check_press_target(
    by_id_all: dict[str, dict[str, Any]],
    scope: str,
    target_id: Optional[str],
    task_filter: Optional[Callable[[dict[str, Any]], bool]],
) -> Optional[tuple[int, dict[str, Any]]]:
    if scope not in ("journal", "post"):
        return None
    if not target_id or target_id not in by_id_all:
        return 404, {"error": f"Target {target_id or ''} not found"}
    if task_filter is not None and not task_filter(by_id_all[target_id]):
        return 403, {"error": "Personal task access forbidden over HTTP"}
    return None


def _read_raw_repo_id(rig_dir: Path) -> str:
    """Read optional raw rig.json repo_id override cleanly without stripping keys."""
    override: Optional[str] = None
    cfg_path = rig_dir / "rig.json"
    if cfg_path.is_file() and not _is_link_or_junction(cfg_path):
        try:
            raw_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raw_cfg = {}
        if isinstance(raw_cfg, dict) and isinstance(raw_cfg.get("repo_id"), str):
            cand = raw_cfg["repo_id"].strip()
            if cand and cand.isprintable() and len(cand) <= 128:
                override = cand
    return sanitize_repo_id(None, rig_dir.parent.name, override=override)


def build_press_payload(
    conn: sqlite3.Connection,
    rig_dir: Path,
    *,
    scope: str = "front_page",
    target_id: Optional[str] = None,
    task_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
) -> tuple[int, dict[str, Any]]:
    """Build airgap-isolated Front Page, Journal, or Post digest payload for /api/press."""
    repo_id = _read_raw_repo_id(rig_dir)
    all_rows = [dict(r) for r in conn.execute("SELECT * FROM tasks ORDER BY priority ASC, created_at DESC").fetchall()]
    by_id_all = {str(r.get("id") or ""): r for r in all_rows}
    if err := _check_press_target(by_id_all, scope, target_id, task_filter):
        return err
    visible = [r for r in all_rows if task_filter is None or task_filter(r)]
    visible_ids = {str(r.get("id") or "") for r in visible}
    events_by_task, friction = _load_visible_press_data(conn, rig_dir, visible_ids)
    if scope == "front_page":
        telem = build_telemetry_summary(rig_dir, task_filter=task_filter)
        return 200, build_front_page_digest(visible, events_by_task, friction, telem, task_filter=task_filter, repo_id=repo_id)
    target_row = by_id_all[str(target_id)]
    if scope == "journal":
        children = [r for r in visible if str(r.get("parent_id") or "") == target_id]
        return 200, build_journal_digest(target_row, children, events_by_task, friction, repo_id=repo_id)
    return 200, build_post_digest(target_row, events_by_task.get(str(target_id), ()), audit_hash=_latest_task_audit_hash(rig_dir, str(target_id)), repo_id=repo_id)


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


def _default_resolve_scope(rig: StigmeRigDB, task_id: str) -> str:
    with rig.get_queue_conn() as conn:
        meta = _extract_review_payload(query_task_events(conn.cursor(), task_id))
    touched = meta.get("touched_paths") or []
    return touched[0] if touched else f"task:{task_id}"


def apply_ui_needs_you_resolve(
    rig_dir: Path,
    data: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    """Resolve an active Needs You item via StigmeRigDB with verified principal and SoD checks."""
    task_id = str(data.get("task_id") or "").strip()
    if not task_id:
        return 400, {"error": "Missing task_id"}
    rig = StigmeRigDB(rig_dir=rig_dir)
    if not rig.get_task(task_id):
        return 404, {"error": "Task not found"}
    scope_glob = str(data.get("scope_glob") or "").strip() or _default_resolve_scope(rig, task_id)
    disposition = str(data.get("disposition") or "approve_once").strip()
    decision_class = str(data.get("decision_class") or "general").strip() or "general"
    rationale = str(data.get("rationale") or "Resolved via Needs You UI").strip() or "Resolved via Needs You UI"
    principal = str(data.get("principal") or "human:operator").strip()
    try:
        res = rig.record_escalation_resolution(
            task_id=task_id,
            scope_glob=scope_glob,
            disposition=disposition,
            principal=principal,
            decision_class=decision_class,
            rationale=rationale,
        )
    except PermissionError as exc:
        return 403, {"ok": False, "task_id": task_id, "error": str(exc)}
    except ValueError as exc:
        return 400, {"ok": False, "task_id": task_id, "error": str(exc)}
    return 200, res
