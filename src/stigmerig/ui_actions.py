"""Clean-room UI query, review card, telemetry, and CAS mutation actions."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import sqlite3
from typing import Any, Callable, Optional

from stigmerig.db import StigmeRigDB, _atomic_write_text, _is_link_or_junction, utc_now_iso
from stigmerig.db_helpers import SHA256_HEX_PATTERN, _read_regular_nonlink_text, audit_read_cache, load_rig_config
from stigmerig.handoff import (
    build_fleet_headline,
    compute_wait_seconds,
    format_activity_item,
    format_wait_duration,
)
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


def _has_agent_events_table(cursor: sqlite3.Cursor) -> bool:
    return cursor.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_events'"
    ).fetchone() is not None


def _parse_stage_row(row: dict[str, Any]) -> dict[str, str]:
    topic = str(row.get("topic") or "")
    raw_payload = str(row.get("payload") or "")
    stage_name, detail = topic.rsplit(".", 1)[-1].title(), ""
    if raw_payload.strip().startswith("{"):
        try:
            parsed = json.loads(raw_payload)
            if isinstance(parsed, dict):
                stage_name = str(parsed.get("stage") or stage_name)
                detail = str(parsed.get("detail") or "")
        except json.JSONDecodeError:
            pass
    return {"stage": stage_name, "topic": topic, "detail": detail, "created_at": str(row.get("created_at") or "")}


def _query_latest_stages(
    cursor: sqlite3.Cursor,
    event_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
) -> dict[str, dict[str, str]]:
    """Read latest stage.* or swarm.stage.* ticker metadata per task from agent_events."""
    if not _has_agent_events_table(cursor):
        return {}
    rows = cursor.execute(
        "SELECT * FROM agent_events "
        "WHERE task_id IS NOT NULL AND (topic LIKE 'stage.%' OR topic LIKE 'swarm.stage.%') "
        "ORDER BY rowid DESC LIMIT 500"
    ).fetchall()
    stages: dict[str, dict[str, str]] = {}
    for raw in rows:
        row = dict(raw)
        if event_filter is not None and not event_filter(row):
            continue
        tid = str(row.get("task_id") or "")
        if tid and tid not in stages:
            stages[tid] = _parse_stage_row(row)
    return stages


def _parse_handoff_row(row: dict[str, Any]) -> Optional[dict[str, Any]]:
    raw_payload = str(row.get("payload") or "")
    parsed: dict[str, Any] = {}
    if raw_payload.strip().startswith("{"):
        try:
            cand = json.loads(raw_payload)
            if isinstance(cand, dict):
                parsed = cand
        except json.JSONDecodeError:
            parsed = {}
    topic = str(row.get("topic") or "")
    default_kind = "return" if topic.endswith(".return") else "request"
    asked_by = str(parsed.get("asked_by") or row.get("author_id") or "")
    return {
        "asked_by": asked_by,
        "recipient_id": str(row.get("recipient_id") or ""),
        "return_to": str(parsed.get("return_to") or asked_by),
        "summary": str(parsed.get("summary") or ""),
        "handoff_kind": str(parsed.get("handoff_kind") or default_kind),
        "created_at": str(row.get("created_at") or ""),
    }


def _query_latest_handoffs(
    cursor: sqlite3.Cursor,
    event_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
) -> dict[str, dict[str, Any]]:
    """Load latest handoff.request/return metadata per task in one batched query."""
    if not _has_agent_events_table(cursor):
        return {}
    rows = cursor.execute(
        "SELECT * FROM agent_events "
        "WHERE task_id IS NOT NULL AND topic IN ('handoff.request', 'handoff.return') "
        "ORDER BY rowid DESC LIMIT 500"
    ).fetchall()
    handoffs: dict[str, dict[str, Any]] = {}
    for raw in rows:
        row = dict(raw)
        if event_filter is not None and not event_filter(row):
            continue
        tid = str(row.get("task_id") or "")
        if tid and tid not in handoffs:
            parsed = _parse_handoff_row(row)
            if parsed is not None:
                handoffs[tid] = parsed
    return handoffs


def _normalize_task_row(
    row: dict[str, Any],
    stages: dict[str, dict[str, str]],
    handoffs: Optional[dict[str, dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Normalize epic type fallback and attach pipeline_stage, handoff, and wait metadata."""
    out = dict(row)
    if not out.get("type"):
        tags = {t.strip().lower() for t in str(out.get("tags") or "").split(",") if t.strip()}
        is_epic = out.get("archetype") == "stigmerig_coordinator" or "epic" in tags
        out["type"] = "epic" if is_epic else "task"
    tid = str(out.get("id") or "")
    out["pipeline_stage"] = stages.get(tid)
    out["handoff"] = (handoffs or {}).get(tid)
    ref_ts = out.get("claimed_at") or out.get("updated_at") or out.get("created_at")
    wait_sec = compute_wait_seconds(str(ref_ts or ""))
    out["wait_seconds"] = wait_sec
    out["wait_label"] = format_wait_duration(wait_sec)
    return out


def query_public_tasks(
    conn: sqlite3.Connection,
    task_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
    *,
    event_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
) -> list[dict[str, Any]]:
    """Fetch public tasks with latest event, stage ticker, handoff, and wait metadata."""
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
    stages = _query_latest_stages(cur, event_filter=event_filter)
    handoffs = _query_latest_handoffs(cur, event_filter=event_filter)
    result: list[dict[str, Any]] = []
    for raw in rows:
        item = dict(raw)
        if task_filter is not None and not task_filter(item):
            continue
        result.append(_normalize_task_row(item, stages, handoffs))
    return result


def _load_visible_task_ids(
    cur: sqlite3.Cursor,
    task_filter: Optional[Callable[[dict[str, Any]], bool]],
) -> set[str]:
    rows = cur.execute("SELECT * FROM tasks").fetchall()
    return {
        str(d.get("id") or "")
        for r in rows
        if (d := dict(r)) and (task_filter is None or task_filter(d))
    }


def _allow_activity_row(
    row: dict[str, Any],
    visible_ids: set[str],
    task_filter: Optional[Callable[[dict[str, Any]], bool]],
    event_filter: Optional[Callable[[dict[str, Any]], bool]],
) -> bool:
    if event_filter is not None and not event_filter(row):
        return False
    tid = str(row.get("task_id") or "").strip()
    if tid:
        return tid in visible_ids
    if task_filter is not None and event_filter is None:
        return False
    return True


def query_public_activity(
    conn: sqlite3.Connection,
    task_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
    *,
    limit: int = 60,
    since: Optional[str] = None,
    event_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
) -> list[dict[str, Any]]:
    """Fetch airgap-filtered plain-English activity feed rows from agent_events."""
    cur = conn.cursor()
    if not _has_agent_events_table(cur):
        return []
    cap = max(1, min(200, int(limit)))
    visible_ids = _load_visible_task_ids(cur, task_filter)
    params: list[Any] = []
    where_sql = ""
    if since:
        where_sql = "WHERE created_at >= ? "
        params.append(since)
    params.append(cap * 4)
    rows = cur.execute(
        f"SELECT * FROM agent_events {where_sql}ORDER BY rowid DESC LIMIT ?",
        params,
    ).fetchall()
    items: list[dict[str, Any]] = []
    for raw in rows:
        row = dict(raw)
        if not _allow_activity_row(row, visible_ids, task_filter, event_filter):
            continue
        items.append(format_activity_item(row))
        if len(items) >= cap:
            break
    return items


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


def _safe_diff_int(metrics: dict[str, Any], key: str, *, allow_negative: bool = False) -> int:
    """Safely coerce a diff_metrics integer field without crashing on malformed values."""
    raw = metrics.get(key, 0)
    if raw is None or isinstance(raw, bool):
        return 0
    if isinstance(raw, float) and not math.isfinite(raw):
        return 0
    if not isinstance(raw, (int, float, str)):
        return 0
    try:
        val = int(raw.strip() if isinstance(raw, str) else raw)
    except (TypeError, ValueError, OverflowError):
        return 0
    return val if (allow_negative or val >= 0) else 0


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
    dm = meta.get("diff_metrics") if isinstance(meta.get("diff_metrics"), dict) else {}
    gr = meta.get("gate_receipt") if isinstance(meta.get("gate_receipt"), dict) else {}
    cfg = load_rig_config(rig_dir)
    tags_list = [t.strip() for t in str(task.get("tags") or "").split(",") if t.strip()]
    hf_tags = {str(t).strip().lower() for t in (cfg.get("high_friction_tags") or ())}
    risk_tags = [t for t in tags_list if t.lower() in hf_tags]
    ev_paths = meta["evidence_paths"]
    status = str(task.get("status") or "")
    return 200, {
        "schema_version": SCHEMA_VERSION, "task_id": task_id, "title": str(task.get("title") or ""),
        "status": status, "wait_state": classify_wait_state(status, tags_list),
        "summary": meta["summary"] or f"Task {task_id} awaiting review verification.",
        "tradeoffs": meta["tradeoffs"], "closure_reason": meta["closure_reason"], "verification_cmd": meta["verification_cmd"],
        "gates": {
            **{k: bool(gr.get(k, False)) for k in ("secrets", "traps", "health_diff", "test_lock")},
            "verified_source": str(gr.get("source") or "unverified"),
            "evidence_attached": bool(ev_paths), "evidence_paths": ev_paths[:6],
        },
        "diff": {
            "net_loc_delta": _safe_diff_int(dm, "net_loc_delta", allow_negative=True),
            **{k: _safe_diff_int(dm, k) for k in ("lines_added", "lines_deleted", "files_deleted")},
            "touched_files": meta["touched_paths"][:12],
        },
        "risk": {
            "high_friction": bool(risk_tags), "risk_tags": risk_tags, "claimed_by": task.get("claimed_by"),
            "pending_review_count": _count_visible_pending_review(cur, task_filter),
            "max_pending_review": int(cfg.get("max_pending_review") or 3),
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
    token_usage = {"records": 0, "tokens_in": 0, "tokens_out": 0, "total_tokens": 0, "cost_usd": 0.0, "duration_ms": 0}
    if (rig_dir / "audit.db").is_file():
        db_obj = StigmeRigDB(rig_dir=rig_dir)
        audit_ok, _ = db_obj.verify_audit_chain()
        token_usage = db_obj.get_task_usage_summary()["totals"]
    elif (rig_dir / "queue.db").is_file():
        token_usage = StigmeRigDB(rig_dir=rig_dir).get_task_usage_summary()["totals"]
    fpath = rig_dir / "friction.jsonl"
    ftext = None if (_is_link_or_junction(rig_dir) or _is_link_or_junction(fpath)) else _read_regular_nonlink_text(fpath, rig_dir, errors="replace")
    friction_count = sum(1 for ln in ftext.splitlines() if ln.strip()) if ftext is not None else 0
    urgency = "critical" if (waiting_human > 0 or pending_review >= max_rev) else ("elevated" if (friction_count > 0 and active_wip > 0) else "normal")
    from stigmerig.telemetry import TelemetryExporter

    exporter = TelemetryExporter(StigmeRigDB(rig_dir=rig_dir))
    budget_status = exporter.evaluate_budget_status()
    rbac = exporter.compute_mcp_rbac_metrics()
    return {
        "audit_chain_ok": audit_ok,
        "pending_review": pending_review,
        "max_pending_review": max_rev,
        "active_wip": active_wip,
        "waiting_human_count": waiting_human,
        "friction_count": friction_count,
        "context_urgency": urgency,
        "token_usage": token_usage,
        "budget_status": budget_status,
        "escalation_posture": _safe_escalation_posture(rig_dir),
        "witness_posture": _safe_witness_posture(rig_dir),
        "mcp_rbac_enabled": bool(rbac.get("enabled", False)),
        "mcp_rbac_deny": max(0, int(rbac.get("deny", 0))),
    }


def _degraded_escalation_posture() -> dict[str, Any]:
    return {
        "status": "invalid",
        "degraded": True,
        "policy_lock_configured": False,
        "require_verified_principal": False,
        "default_expires_days": 0,
        "max_delegated_fan_in": 0,
        "approval_threshold": 0,
        "immutable_tags_count": 0,
        "immutable_globs_count": 0,
        "always_ask_globs_count": 0,
        "team_members_count": 0,
        "codeowners_configured": False,
        "policy_sha256_prefix": "",
    }


def _safe_escalation_posture(rig_dir: Path) -> dict[str, Any]:
    from stigmerig.policy import summarize_escalation_posture

    try:
        return summarize_escalation_posture(rig_dir)
    except (OSError, ValueError, TypeError, PermissionError):
        return _degraded_escalation_posture()


def _safe_witness_posture(rig_dir: Path) -> dict[str, Any]:
    from stigmerig.nist_report import _default_witness_posture, get_local_witness_posture

    try:
        abs_rig = Path(os.path.abspath(str(rig_dir)))
        wpath = rig_dir / "audit_witness.json"
        if any(_is_link_or_junction(p) for p in (rig_dir, *rig_dir.parents, abs_rig, *abs_rig.parents, wpath)):
            return _default_witness_posture("invalid")
        if not wpath.exists():
            return _default_witness_posture("unanchored_local")
        return get_local_witness_posture(rig_dir)
    except (OSError, ValueError, TypeError, PermissionError, sqlite3.DatabaseError):
        return _default_witness_posture("invalid")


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
    *,
    event_filter: Optional[Callable[[dict[str, Any]], bool]] = None,
) -> dict[str, Any]:
    """Build prioritized human triage queue (waiting_human, blocked, review) with airgap filtering."""
    visible = query_public_tasks(conn, task_filter, event_filter=event_filter)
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
        "fleet_headline": build_fleet_headline(visible, stalled_after_sec=3600),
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
    from stigmerig.telemetry import _load_friction_jsonl_safe

    friction = [e for e in _load_friction_jsonl_safe(rig_dir) if e["task_id"] in visible_ids]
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
            from stigmerig.safe_io import read_regular_nonlink_json

            raw_cfg = read_regular_nonlink_json(cfg_path)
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


def build_doctor_payload(rig_dir: Path) -> tuple[int, dict[str, Any]]:
    """Return read-only 4-chunk doctor diagnostics without secret values or 500 crashes."""
    from stigmerig.doctor import build_doctor_autofix_preview, run_rig_doctor

    try:
        report = run_rig_doctor(rig_dir)
    except (sqlite3.DatabaseError, OSError, ValueError) as exc:
        return 200, {
            "schema_version": SCHEMA_VERSION,
            "status": "critical",
            "degraded": True,
            "error_type": type(exc).__name__,
            "state_and_audit": {"status": "FAIL", "audit_ok": False, "issues": [{"level": "FAIL", "code": "doctor_error", "msg": f"Diagnostics unavailable: {type(exc).__name__}"}]},
            "policy_and_hygiene": {"status": "FAIL", "issues": []},
            "queue_and_leases": {"status": "FAIL", "issues": []},
            "verdict": {"status": "critical", "fail_count": 1, "warn_count": 0},
        }
    payload = dict(report)
    payload["schema_version"] = SCHEMA_VERSION
    try:
        fix_preview = build_doctor_autofix_preview(rig_dir, report)
    except (sqlite3.DatabaseError, OSError, ValueError, KeyError, TypeError):
        fix_preview = {
            "ok": False,
            "exit_code": 2,
            "dry_run": True,
            "blocked_reason": "preview_unavailable",
            "planned_actions": [],
            "planned_count": 0,
            "before_status": str(report.get("status", "unknown")),
        }
    verdict = dict(payload.get("verdict")) if isinstance(payload.get("verdict"), dict) else {}
    verdict["fix_preview"] = fix_preview
    payload["verdict"] = verdict
    return 200, payload


def build_nist_report_payload(rig_dir: Path) -> tuple[int, dict[str, Any]]:
    """Return read-only NIST local evidence summary without raw audit payloads or 500 crashes."""
    from stigmerig.db_helpers import GENESIS_HASH
    from stigmerig.nist_report import build_nist_compliance_report, get_local_witness_posture

    try:
        payload = build_nist_compliance_report(rig_dir)
        if isinstance(payload, dict) and "witness_posture" not in payload:
            payload["witness_posture"] = get_local_witness_posture(rig_dir)
        return 200, payload
    except (sqlite3.DatabaseError, OSError, ValueError) as exc:
        return 200, {
            "schema_version": SCHEMA_VERSION,
            "report_type": "stigmerig_nist_local_evidence",
            "degraded": True,
            "error_type": type(exc).__name__,
            "audit_merkle_root": GENESIS_HASH,
            "summary": {"met": 0, "partial": 0, "unconfigured": 0},
            "controls": [],
            "scope_note": "Degraded report: local database or policy could not be read.",
        }


_NEXT_POLICY_TIER: dict[str, Optional[str]] = {
    "none": "team",
    "solo": "team",
    "team": "enterprise",
    "enterprise": None,
    "custom": None,
}


def build_policy_payload(rig_dir: Path) -> tuple[int, dict[str, Any]]:
    """Return redacted policy check plus optional next-tier profile upgrade diff preview."""
    from stigmerig.policy import _guess_current_profile, _load_existing_rig, diff_rig_profile, validate_rig_policy

    try:
        validation = validate_rig_policy(rig_dir)
        existing, had_existing, _pre_sha, err_code = _load_existing_rig(rig_dir)
        if err_code is not None or existing is None:
            current_profile = "invalid"
        elif not had_existing:
            current_profile = "none"
        else:
            current_profile = _guess_current_profile(existing)
        next_profile = _NEXT_POLICY_TIER.get(current_profile)
        diff_res = diff_rig_profile(rig_dir, next_profile) if next_profile else None
        return 200, {
            **validation,
            "schema_version": SCHEMA_VERSION,
            "degraded": False,
            "current_profile": current_profile,
            "next_profile": next_profile,
            "next_tier_diff": diff_res,
        }
    except (sqlite3.DatabaseError, OSError, ValueError) as exc:
        return 200, {
            "schema_version": SCHEMA_VERSION,
            "ok": False,
            "exit_code": 2,
            "status": "FAIL",
            "rig_json": False,
            "degraded": True,
            "error_type": type(exc).__name__,
            "current_profile": "unknown",
            "next_profile": None,
            "next_tier_diff": None,
            "escalation_posture": _degraded_escalation_posture(),
            "issues": [{"level": "FAIL", "code": "policy_error", "field": "rig.json", "message": f"Policy unavailable: {type(exc).__name__}"}],
        }


def _dir_has_sentinel_ci_local(node: Path) -> bool:
    if not node.is_dir():
        return False
    try:
        return any(entry.name.casefold() == "do_not_read_unless_requested.md" for entry in os.scandir(node))
    except OSError:
        return True


_BUNDLE_LEAF_FILES: tuple[str, ...] = (
    "rig.json",
    "queue.db",
    "audit.db",
    "mcp_rbac_stats.json",
    "traps.json",
)


def _check_rig_dir_safe(rig_dir: Path, raw_rig_dir: Optional[Path] = None) -> None:
    """Reject symlink/junction or sentinel directories, ancestors, and leaf artifacts before any read."""
    roots = [Path(rig_dir)]
    if raw_rig_dir is not None:
        roots.insert(0, Path(raw_rig_dir))
    seen: set[str] = set()
    for root in roots:
        for node in (root, *root.parents):
            key = str(node)
            if key in seen:
                continue
            seen.add(key)
            if _is_link_or_junction(node):
                raise PermissionError("Governance bundle blocked: symlink or junction path")
            if _dir_has_sentinel_ci_local(node):
                raise PermissionError("Governance bundle blocked: sentinel directory")
    resolved = Path(rig_dir)
    for leaf in _BUNDLE_LEAF_FILES:
        if _is_link_or_junction(resolved / leaf):
            raise PermissionError("Governance bundle blocked: symlinked artifact")


def _summarize_doctor_issues(raw_issues: list[Any]) -> tuple[int, int, list[str]]:
    fail_n = 0
    warn_n = 0
    code_set: set[str] = set()
    for item in raw_issues:
        lvl = item.get("level")
        if lvl == "FAIL":
            fail_n += 1
        elif lvl == "WARN":
            warn_n += 1
        code = item.get("code")
        if code:
            code_set.add(str(code)[:64])
    return fail_n, warn_n, sorted(code_set)[:25]


def _project_doctor_bundle(rig_dir: Path) -> dict[str, Any]:
    _code, payload = build_doctor_payload(rig_dir)
    c1 = payload.get("state_and_audit") or {}
    c2 = payload.get("policy_and_hygiene") or {}
    c3 = payload.get("queue_and_leases") or {}
    raw_issues = [*(c1.get("issues") or ()), *(c2.get("issues") or ()), *(c3.get("issues") or ())]
    fail_n, warn_n, codes = _summarize_doctor_issues(raw_issues)
    return {
        "status": str(payload.get("status") or "critical"),
        "degraded": bool(payload.get("degraded", False)),
        "elapsed_ms": float(payload.get("elapsed_ms") or 0.0),
        "audit_ok": bool(c1.get("audit_ok", False)),
        "wal_mode": bool(c1.get("wal_mode", False)),
        "budget_status": str(c2.get("budget_status") or "unconfigured"),
        "active_wip": int(c3.get("active_wip") or 0),
        "pending_review": int(c3.get("pending_review") or 0),
        "expired_leases": int(c3.get("expired_leases") or 0),
        "friction_count": int(c2.get("friction_count") or 0),
        "fail_count": fail_n,
        "warn_count": warn_n,
        "issue_codes": codes,
    }


def _project_policy_bundle(rig_dir: Path) -> dict[str, Any]:
    _code, payload = build_policy_payload(rig_dir)
    s = payload.get("summary") or {}
    issues = payload.get("issues") or ()
    issue_codes = [
        {"level": str(i.get("level") or "WARN"), "code": str(i.get("code") or "")[:64], "field": str(i.get("field") or "")[:64]}
        for i in issues[:25]
    ]
    return {
        "ok": payload.get("ok") is True,
        "exit_code": int(payload.get("exit_code") if payload.get("exit_code") is not None else 2),
        "status": str(payload.get("status") or "FAIL"),
        "rig_json": bool(payload.get("rig_json", False)),
        "degraded": bool(payload.get("degraded", False)),
        "current_profile": str(payload.get("current_profile") or "unknown"),
        "teams_configured": bool(s.get("teams_configured", False)),
        "budgets_configured": bool(s.get("budgets_configured", False)),
        "mcp_rbac_configured": bool(s.get("mcp_rbac_configured", False)),
        "traps_configured": bool(s.get("traps_configured", False)),
        "policy_lock_configured": bool(s.get("policy_lock_configured", False)),
        "escalation_configured": bool(s.get("escalation_configured", False)),
        "escalation_posture": dict(payload.get("escalation_posture") or _degraded_escalation_posture()),
        "fail_count": int(s.get("fail_count") or 0),
        "warn_count": int(s.get("warn_count") or 0),
        "issue_codes": issue_codes,
    }


def _project_audit_and_nist_bundle(rig_dir: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    audit_raw = StigmeRigDB(rig_dir=rig_dir).summarize_audit_log(top_n=10)
    audit = {
        "ok": audit_raw.get("ok") is True,
        "entries": int(audit_raw.get("entries") or 0),
        "merkle_root": str(audit_raw.get("merkle_root") or ""),
        "merkle_root_prefix": str(audit_raw.get("merkle_root_prefix") or ""),
        "first_ts": audit_raw.get("first_ts"),
        "last_ts": audit_raw.get("last_ts"),
        "by_status": dict(audit_raw.get("by_status") or {}),
        "top_actions": list((audit_raw.get("top_actions") or ())[:10]),
    }
    _code, nist_raw = build_nist_report_payload(rig_dir)
    controls = [
        {"control_id": str(c.get("control_id") or "")[:64], "status": str(c.get("status") or "unconfigured")}
        for c in (nist_raw.get("controls") or ())[:7]
    ]
    nist = {
        "report_type": str(nist_raw.get("report_type") or "stigmerig.nist.compliance.v1"),
        "degraded": bool(nist_raw.get("degraded", False)),
        "audit_merkle_root": str(nist_raw.get("audit_merkle_root") or ""),
        "summary": dict(nist_raw.get("summary") or {"met": 0, "partial": 0, "unconfigured": 0, "total": 0}),
        "controls": controls,
    }
    return audit, nist


def _canonical_bundle_for_digest(bundle: dict[str, Any]) -> dict[str, Any]:
    canonical = {k: v for k, v in bundle.items() if k not in ("generated_at", "content_sha256", "bundle_sha256")}
    doc = canonical.get("doctor")
    if isinstance(doc, dict):
        canonical["doctor"] = {k: v for k, v in doc.items() if k != "elapsed_ms"}
    return canonical


def compute_bundle_content_sha256(bundle: dict[str, Any]) -> str:
    """Compute deterministic SHA-256 hex digest excluding volatile timestamps and elapsed_ms."""
    raw = json.dumps(_canonical_bundle_for_digest(bundle), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _degraded_governance_bundle(error_type: str) -> dict[str, Any]:
    from stigmerig.db_helpers import GENESIS_HASH

    bundle: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "bundle_type": "stigmerig.governance.bundle.v1",
        "generated_at": utc_now_iso(),
        "ok": False,
        "degraded": True,
        "error_type": error_type,
        "doctor": {"status": "critical", "degraded": True, "elapsed_ms": 0.0, "audit_ok": False, "wal_mode": False, "budget_status": "error", "active_wip": 0, "pending_review": 0, "expired_leases": 0, "friction_count": 0, "fail_count": 1, "warn_count": 0, "issue_codes": ["bundle_error"]},
        "policy": {"ok": False, "exit_code": 2, "status": "FAIL", "rig_json": False, "degraded": True, "current_profile": "unknown", "teams_configured": False, "budgets_configured": False, "mcp_rbac_configured": False, "traps_configured": False, "policy_lock_configured": False, "escalation_configured": False, "escalation_posture": _degraded_escalation_posture(), "fail_count": 1, "warn_count": 0, "issue_codes": []},
        "audit": {"ok": False, "entries": 0, "merkle_root": GENESIS_HASH, "merkle_root_prefix": GENESIS_HASH[:16], "first_ts": None, "last_ts": None, "by_status": {}, "top_actions": []},
        "rbac": {"enabled": False, "allow": 0, "deny": 0, "total": 0, "deny_rate": 0.0, "top_denied_tools": [], "top_denied_roles": [], "top_deny_reasons": [], "updated_at": None},
        "nist": {"report_type": "stigmerig.nist.compliance.v1", "degraded": True, "audit_merkle_root": GENESIS_HASH, "summary": {"met": 0, "partial": 0, "unconfigured": 0, "total": 0}, "controls": []},
    }
    bundle["content_sha256"] = compute_bundle_content_sha256(bundle)
    return bundle


def _guard_rig_dir_paths(
    rig_dir: Path,
    raw_rig_dir: Optional[Path] = None,
    input_rig_dir: Optional[Path] = None,
) -> None:
    if input_rig_dir is not None:
        _check_rig_dir_safe(rig_dir, input_rig_dir)
    _check_rig_dir_safe(rig_dir, raw_rig_dir)


def build_governance_bundle(
    rig_dir: Path,
    raw_rig_dir: Optional[Path] = None,
    input_rig_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """Build strictly redacted read-only governance evidence bundle for CI/auditors."""
    from stigmerig.telemetry import summarize_mcp_rbac_dir

    _guard_rig_dir_paths(rig_dir, raw_rig_dir, input_rig_dir)
    with audit_read_cache():
        doctor = _project_doctor_bundle(rig_dir)
        policy = _project_policy_bundle(rig_dir)
        audit, nist = _project_audit_and_nist_bundle(rig_dir)
        rbac = summarize_mcp_rbac_dir(rig_dir, top_n=5)
    degraded = bool(doctor["degraded"] or policy["degraded"] or nist["degraded"] or not audit["ok"])
    ok = bool(policy["ok"] and audit["ok"] and doctor["status"] != "critical" and not degraded)
    bundle: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "bundle_type": "stigmerig.governance.bundle.v1",
        "generated_at": utc_now_iso(),
        "ok": ok,
        "degraded": degraded,
        "doctor": doctor,
        "policy": policy,
        "audit": audit,
        "rbac": rbac,
        "nist": nist,
    }
    bundle["content_sha256"] = compute_bundle_content_sha256(bundle)
    return bundle


def build_bundle_payload(
    rig_dir: Path,
    raw_rig_dir: Optional[Path] = None,
    input_rig_dir: Optional[Path] = None,
) -> tuple[int, dict[str, Any]]:
    """Return HTTP (status_code, payload) for read-only GET /api/bundle with fail-closed 403."""
    try:
        _guard_rig_dir_paths(rig_dir, raw_rig_dir, input_rig_dir)
    except PermissionError as exc:
        return 403, {"error": str(exc)}
    try:
        return 200, build_governance_bundle(rig_dir, raw_rig_dir=raw_rig_dir, input_rig_dir=input_rig_dir)
    except (sqlite3.DatabaseError, OSError, ValueError) as exc:
        return 200, _degraded_governance_bundle(type(exc).__name__)


def _classify_manifest_mismatch(sha_ok: bool, root_ok: bool) -> str:
    if not sha_ok and not root_ok:
        return "bundle_sha256_and_merkle_root_mismatch"
    return "audit_merkle_root_mismatch" if sha_ok else "bundle_sha256_mismatch"


def validate_bundle_manifest_schema(manifest: Any) -> Optional[str]:
    """Validate governance bundle manifest schema and return fixed error code or None."""
    if not isinstance(manifest, dict):
        return "invalid_manifest_schema"
    if manifest.get("manifest_type") != "stigmerig.governance.bundle.manifest.v1":
        return "invalid_manifest_schema"
    if "schema_version" in manifest:
        sv = manifest["schema_version"]
        if isinstance(sv, bool) or sv != 1:
            return "invalid_manifest_schema"
    if "bundle_type" in manifest and manifest["bundle_type"] != "stigmerig.governance.bundle.v1":
        return "invalid_manifest_schema"
    for key in ("bundle_sha256", "audit_merkle_root"):
        val = manifest.get(key)
        if not isinstance(val, str) or not SHA256_HEX_PATTERN.fullmatch(val):
            return "invalid_manifest_schema"
    return None


def _validate_min_entries_floor(min_entries: Optional[int]) -> Optional[int]:
    if min_entries is None:
        return None
    if isinstance(min_entries, bool) or not isinstance(min_entries, int) or min_entries < 0:
        raise ValueError("min_entries must be a non-negative integer (>= 0)")
    return min_entries


def _extract_nonneg_int(raw: Any) -> Optional[int]:
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
        return raw
    return None


def _with_min_entries(
    res: dict[str, Any],
    min_entries: Optional[int],
    floor_ok: bool,
    floor_err: str,
) -> dict[str, Any]:
    if min_entries is None:
        return res
    res["min_entries"] = min_entries
    res["min_entries_ok"] = floor_ok
    res["verified"] = bool(res["verified"]) and floor_ok
    res["ok"] = bool(res["ok"]) and floor_ok
    if res["error"] is None and not floor_ok:
        res["error"] = floor_err
    return res


def _apply_manifest_floor(res: dict[str, Any], manifest: Any, live: dict[str, Any], floor: Optional[int]) -> dict[str, Any]:
    if floor is None:
        return res
    m_ent = _extract_nonneg_int(manifest.get("audit_entries"))
    l_ent = _extract_nonneg_int((live.get("audit") or {}).get("entries"))
    floor_ok = (m_ent is not None and m_ent >= floor) and (l_ent is not None and l_ent >= floor)
    err = "missing_or_invalid_audit_entries" if (m_ent is None or l_ent is None) else "audit_entries_below_min_entries"
    return _with_min_entries(res, floor, floor_ok, err)


def _apply_pair_floor(res: dict[str, Any], bundle: Any, manifest: Any, floor: Optional[int]) -> dict[str, Any]:
    if floor is None:
        return res
    b_ent = _extract_nonneg_int((bundle.get("audit") or {}).get("entries"))
    m_ent = _extract_nonneg_int(manifest.get("audit_entries"))
    if b_ent is None or m_ent is None:
        return _with_min_entries(res, floor, False, "missing_or_invalid_audit_entries")
    if b_ent != m_ent:
        return _with_min_entries(res, floor, False, "audit_entries_mismatch")
    return _with_min_entries(res, floor, b_ent >= floor, "audit_entries_below_min_entries")


def _attach_failed_floor(res: dict[str, Any], min_entries: Optional[int]) -> dict[str, Any]:
    if min_entries is not None:
        res["min_entries"] = min_entries
        res["min_entries_ok"] = False
    return res


def verify_governance_bundle_manifest(
    rig_dir: Path,
    manifest: Any,
    raw_rig_dir: Optional[Path] = None,
    input_rig_dir: Optional[Path] = None,
    min_entries: Optional[int] = None,
    error_override: Optional[str] = None,
) -> dict[str, Any]:
    """Verify a governance bundle manifest against live recomputed rig state."""
    floor = _validate_min_entries_floor(min_entries)
    _guard_rig_dir_paths(rig_dir, raw_rig_dir, input_rig_dir)
    schema_err = error_override or validate_bundle_manifest_schema(manifest)
    if schema_err is not None:
        return _attach_failed_floor({
            "schema_version": SCHEMA_VERSION,
            "verification_type": "stigmerig.governance.bundle.manifest.verify.v1",
            "manifest_type": "stigmerig.governance.bundle.manifest.v1",
            "ok": False,
            "verified": False,
            "bundle_sha256_match": False,
            "audit_merkle_root_match": False,
            "expected_bundle_sha256": None,
            "live_bundle_sha256": None,
            "expected_audit_merkle_root": None,
            "live_audit_merkle_root": None,
            "error": schema_err,
        }, floor)
    live = build_governance_bundle(rig_dir, raw_rig_dir=raw_rig_dir, input_rig_dir=input_rig_dir)
    exp_sha = str(manifest["bundle_sha256"]).lower()
    exp_root = str(manifest["audit_merkle_root"]).lower()
    live_sha = str(live.get("content_sha256") or "").lower()
    live_root = str((live.get("audit") or {}).get("merkle_root") or "").lower()
    sha_ok = bool(SHA256_HEX_PATTERN.fullmatch(live_sha)) and hmac.compare_digest(exp_sha, live_sha)
    root_ok = bool(SHA256_HEX_PATTERN.fullmatch(live_root)) and hmac.compare_digest(exp_root, live_root)
    verified = sha_ok and root_ok
    res = {
        "schema_version": SCHEMA_VERSION,
        "verification_type": "stigmerig.governance.bundle.manifest.verify.v1",
        "manifest_type": "stigmerig.governance.bundle.manifest.v1",
        "ok": verified,
        "verified": verified,
        "bundle_sha256_match": sha_ok,
        "audit_merkle_root_match": root_ok,
        "expected_bundle_sha256": exp_sha,
        "live_bundle_sha256": live_sha or None,
        "expected_audit_merkle_root": exp_root,
        "live_audit_merkle_root": live_root or None,
        "error": None if verified else _classify_manifest_mismatch(sha_ok, root_ok),
    }
    return _apply_manifest_floor(res, manifest, live, floor)


_BUNDLE_SECTIONS: tuple[str, ...] = ("doctor", "policy", "audit", "rbac", "nist")


def _validate_bundle_sections(bundle: dict[str, Any]) -> Optional[str]:
    for flag in ("ok", "degraded"):
        if flag in bundle and not isinstance(bundle[flag], bool):
            return "invalid_bundle_schema"
    for sec in _BUNDLE_SECTIONS:
        if sec in bundle and not isinstance(bundle[sec], dict):
            return "invalid_bundle_schema"
    audit = bundle.get("audit")
    if isinstance(audit, dict) and "merkle_root" in audit:
        mr = audit["merkle_root"]
        if not isinstance(mr, str) or not SHA256_HEX_PATTERN.fullmatch(mr):
            return "invalid_bundle_schema"
    return None


def validate_governance_bundle_schema(bundle: Any) -> Optional[str]:
    """Validate saved governance bundle JSON schema and return fixed error code or None."""
    if not isinstance(bundle, dict) or "manifest_type" in bundle:
        return "invalid_bundle_schema"
    if bundle.get("bundle_type") != "stigmerig.governance.bundle.v1":
        return "invalid_bundle_schema"
    if "schema_version" in bundle:
        sv = bundle["schema_version"]
        if isinstance(sv, bool) or sv != SCHEMA_VERSION:
            return "invalid_bundle_schema"
    sec_err = _validate_bundle_sections(bundle)
    if sec_err is not None:
        return sec_err
    sha = bundle.get("content_sha256")
    if not isinstance(sha, str) or not SHA256_HEX_PATTERN.fullmatch(sha):
        return "invalid_bundle_schema"
    return None


def verify_governance_bundle(
    bundle: Any,
    error_override: Optional[str] = None,
    min_entries: Optional[int] = None,
) -> dict[str, Any]:
    """Verify embedded content_sha256 of a saved governance bundle strictly offline."""
    floor = _validate_min_entries_floor(min_entries)
    err = error_override or validate_governance_bundle_schema(bundle)
    if err is not None:
        return _attach_failed_floor({
            "schema_version": SCHEMA_VERSION,
            "verification_type": "stigmerig.governance.bundle.verify.v1",
            "bundle_type": "stigmerig.governance.bundle.v1",
            "ok": False,
            "verified": False,
            "content_sha256_match": False,
            "expected_content_sha256": None,
            "computed_content_sha256": None,
            "audit_merkle_root": None,
            "bundle_ok": None,
            "bundle_degraded": None,
            "error": err,
        }, floor)
    exp_sha = str(bundle["content_sha256"]).lower()
    computed_sha = compute_bundle_content_sha256(bundle).lower()
    sha_ok = bool(SHA256_HEX_PATTERN.fullmatch(computed_sha)) and hmac.compare_digest(exp_sha, computed_sha)
    audit = bundle.get("audit")
    raw_root = audit.get("merkle_root") if isinstance(audit, dict) else None
    merkle_root = raw_root.lower() if isinstance(raw_root, str) and SHA256_HEX_PATTERN.fullmatch(raw_root) else None
    res = {
        "schema_version": SCHEMA_VERSION,
        "verification_type": "stigmerig.governance.bundle.verify.v1",
        "bundle_type": "stigmerig.governance.bundle.v1",
        "ok": sha_ok,
        "verified": sha_ok,
        "content_sha256_match": sha_ok,
        "expected_content_sha256": exp_sha,
        "computed_content_sha256": computed_sha,
        "audit_merkle_root": merkle_root,
        "bundle_ok": bundle.get("ok") if isinstance(bundle.get("ok"), bool) else None,
        "bundle_degraded": bundle.get("degraded") if isinstance(bundle.get("degraded"), bool) else None,
        "error": None if sha_ok else "content_sha256_mismatch",
    }
    if floor is None:
        return res
    actual = _extract_nonneg_int(audit.get("entries") if isinstance(audit, dict) else None)
    floor_ok = actual is not None and actual >= floor
    ferr = "missing_or_invalid_audit_entries" if actual is None else "audit_entries_below_min_entries"
    return _with_min_entries(res, floor, floor_ok, ferr)


def _pair_failure_payload(bundle_res: dict[str, Any], error: str, content_match: bool) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "verification_type": "stigmerig.governance.bundle.pair.verify.v1",
        "bundle_type": "stigmerig.governance.bundle.v1",
        "manifest_type": "stigmerig.governance.bundle.manifest.v1",
        "ok": False,
        "verified": False,
        "content_sha256_match": content_match,
        "bundle_sha256_match": False,
        "audit_merkle_root_match": False,
        "expected_bundle_sha256": None,
        "bundle_content_sha256": bundle_res.get("expected_content_sha256"),
        "computed_content_sha256": bundle_res.get("computed_content_sha256"),
        "expected_audit_merkle_root": None,
        "bundle_audit_merkle_root": bundle_res.get("audit_merkle_root"),
        "bundle_ok": bundle_res.get("bundle_ok"),
        "bundle_degraded": bundle_res.get("bundle_degraded"),
        "error": error,
    }


def verify_governance_bundle_pair(
    bundle: Any,
    manifest: Any,
    bundle_error: Optional[str] = None,
    manifest_error: Optional[str] = None,
    min_entries: Optional[int] = None,
) -> dict[str, Any]:
    """Cross-verify a saved governance bundle and manifest strictly offline."""
    floor = _validate_min_entries_floor(min_entries)
    bundle_res = verify_governance_bundle(bundle, error_override=bundle_error)
    if bundle_res.get("verified") is not True:
        return _attach_failed_floor(_pair_failure_payload(bundle_res, str(bundle_res.get("error") or "invalid_bundle_schema"), False), floor)
    m_err = manifest_error or validate_bundle_manifest_schema(manifest)
    if m_err is not None:
        return _attach_failed_floor(_pair_failure_payload(bundle_res, m_err, True), floor)
    exp_sha = str(manifest["bundle_sha256"]).lower()
    exp_root = str(manifest["audit_merkle_root"]).lower()
    b_sha = str(bundle_res.get("expected_content_sha256") or "").lower()
    b_root = str(bundle_res.get("audit_merkle_root") or "").lower()
    sha_ok = bool(SHA256_HEX_PATTERN.fullmatch(b_sha)) and hmac.compare_digest(exp_sha, b_sha)
    root_ok = bool(SHA256_HEX_PATTERN.fullmatch(b_root)) and hmac.compare_digest(exp_root, b_root)
    verified = sha_ok and root_ok
    res = {
        "schema_version": SCHEMA_VERSION,
        "verification_type": "stigmerig.governance.bundle.pair.verify.v1",
        "bundle_type": "stigmerig.governance.bundle.v1",
        "manifest_type": "stigmerig.governance.bundle.manifest.v1",
        "ok": verified,
        "verified": verified,
        "content_sha256_match": True,
        "bundle_sha256_match": sha_ok,
        "audit_merkle_root_match": root_ok,
        "expected_bundle_sha256": exp_sha,
        "bundle_content_sha256": b_sha or None,
        "computed_content_sha256": bundle_res.get("computed_content_sha256"),
        "expected_audit_merkle_root": exp_root,
        "bundle_audit_merkle_root": b_root or None,
        "bundle_ok": bundle_res.get("bundle_ok"),
        "bundle_degraded": bundle_res.get("bundle_degraded"),
        "error": None if verified else _classify_manifest_mismatch(sha_ok, root_ok),
    }
    return _apply_pair_floor(res, bundle, manifest, floor)
