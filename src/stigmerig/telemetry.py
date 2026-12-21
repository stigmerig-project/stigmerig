"""StigmeRig telemetry exporter for Mermaid sequence diagrams and metrics."""

from __future__ import annotations

import datetime
import inspect
import json
import math
import os
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from stigmerig.db import BAND_METRICS, DEFAULT_FRONTIER_MODEL_TOKENS, StigmeRigDB, _escape_md_cell, _is_link_or_junction, _is_self_approval, _validate_diff_metrics, utc_now_iso
from stigmerig.db_helpers import _MAX_TELEMETRY_FILE_BYTES, _read_regular_nonlink_text
from stigmerig.plan import is_doc_lock_task
from stigmerig.rules import classify_wait_state


VERIFY_ONLY_ARCHETYPES: frozenset[str] = frozenset({
    "unit_tester",
    "prose_auditor",
    "policy_gatekeeper",
    "topology_reader",
})

BAND_ACTION_MAP: Dict[str, str] = {
    "insufficient_data": "none",
    "normal": "none",
    "1sigma": "log",
    "2sigma": "diagnose_readonly",
    "3sigma": "propose_or_halt",
}

_BAND_TIER_NAMES: Tuple[str, ...] = ("normal", "1sigma", "2sigma", "3sigma")


def _is_system_bookkeeping_event(ev: Mapping[str, Any]) -> bool:
    """Return True for daemon/system actors or unchanged wake-noop events."""
    actor = str(ev.get("agent") or "").strip().lower()
    if actor in ("system", "daemon") or actor.endswith("@system"):
        return True
    payload = _parse_payload_dict(ev.get("payload") or ev.get("message"))
    return bool(payload.get("wake_noop") or payload.get("wake_ack"))


def _count_waiting_human_tasks(leaf_tasks: Sequence[Mapping[str, Any]]) -> int:
    count = 0
    for task in leaf_tasks:
        tags = [x.strip() for x in str(task.get("tags") or "").split(",") if x.strip()]
        if classify_wait_state(str(task.get("status") or ""), tags) == "waiting_human":
            count += 1
    return count


def _extract_blocked_reason(ev: Mapping[str, Any]) -> str:
    """Extract normalized reason string from one blocked task_event."""
    p_raw = ev.get("payload")
    empty_payload = p_raw is None or p_raw == {} or (isinstance(p_raw, str) and "".join(p_raw.split()) in ("", "{}"))
    payload_raw = (ev.get("message") if empty_payload else p_raw) or ""
    if not payload_raw:
        return "unspecified"
    try:
        parsed = payload_raw if isinstance(payload_raw, dict) else json.loads(payload_raw)
        raw_r = parsed.get("reason") if isinstance(parsed, dict) else parsed
        return raw_r.strip() if isinstance(raw_r, str) and raw_r.strip() else "unspecified"
    except (json.JSONDecodeError, TypeError):
        return payload_raw.strip() if isinstance(payload_raw, str) and payload_raw.strip() else "unspecified"


def _collect_blocked_reasons(events: Sequence[Mapping[str, Any]]) -> Dict[str, int]:
    """Count non-bookkeeping blocked reasons across task events."""
    reason_counts: Dict[str, int] = {}
    for ev in events:
        if ev.get("event_type") != "blocked" or _is_system_bookkeeping_event(ev):
            continue
        reason = _extract_blocked_reason(ev)
        reason_counts[reason] = reason_counts.get(reason, 0) + 1
    return reason_counts


def _query_pushback_override_rate(db: StigmeRigDB) -> float:
    if not db.audit_db_path.is_file():
        return 0.0
    try:
        with db.get_audit_conn() as conn:
            rows = conn.execute(
                "SELECT action, COUNT(*) FROM audit_log "
                "WHERE action IN ('pushback_triggered', 'pushback_override') GROUP BY action"
            ).fetchall()
    except (sqlite3.Error, OSError):
        return 0.0
    counts = {str(r[0]): int(r[1]) for r in rows}
    triggered = counts.get("pushback_triggered", 0)
    overrides = counts.get("pushback_override", 0)
    if triggered <= 0:
        return 0.0
    return round(min(1.0, overrides / triggered), 4)


def _validate_band_inputs(
    samples: Sequence[float | int],
    window: int,
    min_samples: int,
    direction: str,
    rules: str,
) -> List[float]:
    if not isinstance(window, int) or isinstance(window, bool) or window < 5:
        raise ValueError("window must be an int >= 5")
    if not isinstance(min_samples, int) or isinstance(min_samples, bool) or not (5 <= min_samples <= window):
        raise ValueError("min_samples must be an int with 5 <= min_samples <= window")
    if direction not in {"upper", "both"}:
        raise ValueError("direction must be 'upper' or 'both'")
    if rules not in {"western_electric", "sigma"}:
        raise ValueError("rules must be 'western_electric' or 'sigma'")
    if not isinstance(samples, Sequence) or isinstance(samples, (str, bytes)):
        raise ValueError("samples must be a non-string Sequence of finite numbers")
    floats: List[float] = []
    for x in samples:
        if isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(float(x)):
            raise ValueError("samples must contain only finite int or float values")
        floats.append(float(x))
    return floats


def _tail_count_breach(zs: Sequence[float], size: int, threshold: float, needed: int, both: bool) -> bool:
    if len(zs) < size:
        return False
    tail = zs[-size:]
    return sum(1 for z in tail if z > threshold) >= needed or (both and sum(1 for z in tail if z < -threshold) >= needed)


def _eval_we_run_rules(zs: Sequence[float], both: bool) -> Tuple[List[str], int]:
    triggered: List[str] = []
    max_rank = 0
    for size, threshold, needed, name, rank in (
        (3, 2.0, 2, "rule_2_2of3_2sigma", 2),
        (5, 1.0, 4, "rule_3_4of5_1sigma", 2),
        (8, 0.0, 8, "rule_4_8side_drift", 1),
    ):
        if _tail_count_breach(zs, size, threshold, needed, both):
            triggered.append(name)
            max_rank = max(max_rank, rank)
    return triggered, max_rank


def _score_band_z_values(
    recent: Sequence[float],
    mean: float,
    stdev: float,
    direction: str,
    rules: str,
) -> Tuple[str, Optional[float], List[str]]:
    if stdev == 0.0:
        breach = (recent[-1] > mean) if direction == "upper" else (recent[-1] != mean)
        return ("3sigma" if breach else "normal"), (None if breach else 0.0), (["rule_1_3sigma_zero_variance"] if breach else [])
    zs = [(v - mean) / stdev for v in recent]
    z_latest = zs[-1]
    both = direction == "both"
    triggered: List[str] = []
    max_rank = 0
    for threshold, name, rank in ((3.0, "rule_1_3sigma", 3), (2.0, "rule_1_2sigma", 2)):
        if (abs(z_latest) > threshold) if both else (z_latest > threshold):
            triggered.append(name)
            max_rank = max(max_rank, rank)
    if rules == "western_electric":
        we_rules, we_rank = _eval_we_run_rules(zs, both)
        triggered.extend(we_rules)
        max_rank = max(max_rank, we_rank)
    if (abs(z_latest) > 1.0) if both else (z_latest > 1.0):
        triggered.append("rule_0_1sigma")
        max_rank = max(max_rank, 1)
    return _BAND_TIER_NAMES[max_rank], round(z_latest, 4), triggered


def evaluate_western_electric_bands(
    samples: Sequence[float | int],
    window: int = 20,
    min_samples: int = 8,
    direction: str = "upper",
    rules: str = "western_electric",
) -> Dict[str, Any]:
    """Evaluate statistical control bands and Western Electric run rules on a numeric series."""
    floats = _validate_band_inputs(samples, window, min_samples, direction, rules)
    recent = floats[-window:]
    if len(recent) < min_samples:
        return {
            "status": "insufficient_data", "sample_count": len(recent), "min_samples": min_samples,
            "mean": None, "stdev": None, "latest": round(recent[-1], 4) if recent else None,
            "z_score": None, "tier": "insufficient_data", "action": "none", "triggered_rules": [],
        }
    baseline = recent[:-1]
    mean = sum(baseline) / len(baseline)
    stdev = math.sqrt(sum((v - mean) ** 2 for v in baseline) / len(baseline))
    tier, z_score, triggered_rules = _score_band_z_values(recent, mean, stdev, direction, rules)
    return {
        "status": "ok", "sample_count": len(recent), "min_samples": min_samples,
        "mean": round(mean, 4), "stdev": round(stdev, 4), "latest": round(recent[-1], 4),
        "z_score": z_score, "tier": tier, "action": BAND_ACTION_MAP[tier], "triggered_rules": triggered_rules,
    }


_EVENT_TYPE_MAP: Dict[str, str] = {
    "AGENT CREATED": "created",
    "TASK_CREATED": "created",
    "CREATED": "created",
    "AGENT CLAIMED": "claimed",
    "AGENT WORKING": "claimed",
    "CLAIMED": "claimed",
    "AGENT DONE": "completed",
    "AGENT_DONE": "completed",
    "TASK_COMPLETE": "completed",
    "TASK_COMPLETED": "completed",
    "TASK_COMPLETION": "completed",
    "TASK_DONE": "completed",
    "COMPLETED": "completed",
    "AGENT BLOCKED": "blocked",
    "TASK_BLOCKED": "blocked",
    "BLOCKED": "blocked",
    "AGENT CANCELLED": "cancelled",
    "TASK_CANCELLED": "cancelled",
    "CANCELLED": "cancelled",
    "AGENT REVIEW": "review",
    "TASK_REVIEW": "review",
    "REVIEW_SUBMITTED": "review",
    "REVIEW": "review",
    "SELF_EXECUTION_OVERRIDE": "self_execution_override",
}

_COMPLETED_TASK_STATUSES: frozenset[str] = frozenset({
    "done",
    "completed",
    "task_done",
    "task_complete",
    "task_completed",
    "task_completion",
    "agent done",
    "agent_done",
})


def parse_iso(ts_str: str) -> datetime.datetime:
    """Parse ISO UTC timestamp."""
    try:
        s = str(ts_str).strip()
        dt = datetime.datetime.fromisoformat(f"{s[:-1]}+00:00" if s.endswith(("Z", "z")) else s)
    except (ValueError, TypeError):
        return datetime.datetime.now(datetime.timezone.utc)
    return dt.replace(tzinfo=datetime.timezone.utc) if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None else dt


def _try_parse_iso(ts_str: Any) -> Optional[datetime.datetime]:
    try:
        s = ts_str.strip() if isinstance(ts_str, str) else ""
        dt = datetime.datetime.fromisoformat(f"{s[:-1]}+00:00" if s.endswith(("Z", "z")) else s) if s else None
    except (ValueError, TypeError):
        return None
    return None if dt is None else (dt.replace(tzinfo=datetime.timezone.utc) if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None else dt)


def _parse_payload_dict(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw) if isinstance(raw, str) and raw.strip() else {}
    except (json.JSONDecodeError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _sanitize_mermaid_text(value: Any, *, escape_colon: bool = True) -> str:
    """Neutralize Mermaid sequence syntax injection, directives, arrows, and control characters."""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value))
    text = text.replace('"', "'").replace(";", ",")
    if escape_colon:
        text = text.replace(":", " -")
    text = text.replace("%%", "% %").replace("-->>", "->").replace("->>", "->").replace("-->", "->").replace("->", " to ")
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return " ".join(text.split())


def _escape_md_code(value: Any) -> str:
    return _escape_md_cell(value).replace("`", "'")


def _has_force_claimed_marker(raw: Any) -> bool:
    if isinstance(raw, dict):
        vals: Tuple[Any, ...] = (raw.get("reason"), raw.get("message"))
    elif isinstance(raw, str) and raw.strip():
        try:
            p = json.loads(raw)
            vals = (p.get("reason"), p.get("message")) if isinstance(p, dict) else ((p,) if isinstance(p, str) else ())
        except json.JSONDecodeError:
            vals = (raw,)
    else:
        return False
    return any(isinstance(v, str) and "Force-claimed" in v for v in vals)


def _child_interval(
    child: Mapping[str, Any],
    created_ts_by_task: Mapping[str, datetime.datetime],
    claimed_ts_by_task: Mapping[str, Sequence[datetime.datetime]],
    completed_ts_by_task: Mapping[str, datetime.datetime],
    multi_child: bool,
    now_dt: datetime.datetime,
) -> Tuple[datetime.datetime, datetime.datetime, str]:
    """Compute a normalized (start_dt, end_dt, task_id) interval for one epic child."""
    cid = str(child["id"])
    created_dt = _try_parse_iso(child.get("created_at")) or created_ts_by_task.get(cid)
    claims = [ts for ts in claimed_ts_by_task.get(cid, ()) if created_dt is None or ts >= created_dt]
    comp_dt = completed_ts_by_task.get(cid)
    raw_upd_dt = _try_parse_iso(child.get("updated_at"))
    if not claims and multi_child and is_doc_lock_task(child):
        end_dt = comp_dt or raw_upd_dt or created_dt or now_dt
        return (end_dt, end_dt, cid)
    start_dt = min(claims) if claims else (created_dt or now_dt)
    upd_dt = raw_upd_dt or start_dt
    end_dt = comp_dt if (comp_dt is not None and comp_dt >= start_dt) else upd_dt
    return (start_dt, max(end_dt, start_dt), cid)


def _build_epic_wave_intervals(
    children: Sequence[Mapping[str, Any]],
    created_ts_by_task: Mapping[str, datetime.datetime],
    claimed_ts_by_task: Mapping[str, Sequence[datetime.datetime]],
    completed_ts_by_task: Mapping[str, datetime.datetime],
) -> List[Tuple[datetime.datetime, datetime.datetime, str]]:
    """Build sorted (start_dt, end_dt, task_id) intervals for epic wave grouping."""
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    multi_child = len(children) > 1
    intervals = [
        _child_interval(c, created_ts_by_task, claimed_ts_by_task, completed_ts_by_task, multi_child, now_dt)
        for c in children
    ]
    intervals.sort(key=lambda item: (item[0], item[1], item[2]))
    return intervals


class TelemetryExporter:
    """Exports event sequences and duration metrics from SQLite event logs."""

    def __init__(self, db: StigmeRigDB):
        self.db = db

    _TASK_EVENT_QUERIES: Dict[tuple[bool, str], str] = {
        (False, "COALESCE(id, event_id)"): "SELECT * FROM task_events ORDER BY COALESCE(id, event_id) ASC",
        (True, "COALESCE(id, event_id)"): "SELECT * FROM task_events WHERE TRIM(task_id, ' \t\n\r\f\v') = ? ORDER BY COALESCE(id, event_id) ASC",
        (False, "id"): "SELECT * FROM task_events ORDER BY id ASC",
        (True, "id"): "SELECT * FROM task_events WHERE TRIM(task_id, ' \t\n\r\f\v') = ? ORDER BY id ASC",
        (False, "event_id"): "SELECT * FROM task_events ORDER BY event_id ASC",
        (True, "event_id"): "SELECT * FROM task_events WHERE TRIM(task_id, ' \t\n\r\f\v') = ? ORDER BY event_id ASC",
        (False, "rowid"): "SELECT * FROM task_events ORDER BY rowid ASC",
        (True, "rowid"): "SELECT * FROM task_events WHERE TRIM(task_id, ' \t\n\r\f\v') = ? ORDER BY rowid ASC",
    }

    def _fetch_task_event_rows(self, task_id: Optional[str]) -> List[Dict[str, Any]]:
        if not self.db.queue_db_path.is_file():
            return []
        params: List[Any] = [task_id] if task_id is not None else []
        with self.db.get_queue_conn() as conn:
            cur = conn.cursor()
            cur.execute("PRAGMA table_info(task_events)")
            cols = {r["name"] for r in cur.fetchall()}
            if not cols or "task_id" not in cols:
                return []
            order_col = "COALESCE(id, event_id)" if {"id", "event_id"} <= cols else ("id" if "id" in cols else ("event_id" if "event_id" in cols else "rowid"))
            cur.execute(self._TASK_EVENT_QUERIES[(task_id is not None, order_col)], params)
            return [dict(r) for r in cur.fetchall()]

    @staticmethod
    def _normalize_task_event_row(r: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        clean_tid = str(r["task_id"]).strip() if r.get("task_id") is not None else ""
        if not clean_tid:
            return None
        norm: Dict[str, Any] = {**r, "task_id": clean_tid}
        if norm.get("id") is None and "event_id" in norm:
            norm["id"] = norm["event_id"]
        for b_col, a_col in (("agent", "actor"), ("payload", "message"), ("timestamp", "created_at")):
            b_val, a_val = norm.get(b_col), norm.get(a_col)
            b_empty = b_val is None or (isinstance(b_val, str) and not b_val.strip())
            if b_empty and ((a_val is not None and str(a_val).strip()) or (b_col not in norm and a_col in norm)):
                norm[b_col] = a_val
        norm.setdefault("timestamp", "")
        raw_event_type = str(norm.get("event_type") or "").strip()
        norm["raw_event_type"] = raw_event_type
        norm["event_type"] = _EVENT_TYPE_MAP.get(raw_event_type.upper(), raw_event_type)
        return norm

    def get_events(self, task_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Fetch chronological task events from queue.db supporting both Tier A and Tier B schemas."""
        if task_id is not None:
            task_id = str(task_id).strip()
            if not task_id:
                return []
        raw_rows = self._fetch_task_event_rows(task_id)
        out: List[Dict[str, Any]] = []
        for row in raw_rows:
            norm = self._normalize_task_event_row(row)
            if norm is not None:
                out.append(norm)
        return out

    @staticmethod
    def _collect_mermaid_participants(events: Sequence[Mapping[str, Any]]) -> List[str]:
        participants: List[str] = ["System"]
        for ev in events:
            agent = str(ev.get("agent") or "").strip() or "System"
            if agent not in participants:
                participants.append(agent)
            raw_verifier = _parse_payload_dict(ev.get("payload")).get("verifier")
            verifier = raw_verifier.strip() if isinstance(raw_verifier, str) else ""
            if verifier and verifier not in participants:
                participants.append(verifier)
        return participants

    @staticmethod
    def _build_mermaid_actor_lines(participants: Sequence[str]) -> Tuple[Dict[str, str], List[str]]:
        actor_map: Dict[str, str] = {}
        used_ids: set[str] = set()
        lines: List[str] = []
        for p in participants:
            is_plain = bool(re.fullmatch(r"[A-Za-z0-9_]+", p))
            base = p if is_plain else (re.sub(r"[^A-Za-z0-9_]", "_", p).strip("_") or "actor")
            safe_id, counter = base, 1
            while safe_id in used_ids:
                safe_id = f"{base}_{counter}"
                counter += 1
            used_ids.add(safe_id)
            actor_map[p] = safe_id
            lines.append(f"    actor {safe_id}" if is_plain else f'    actor {safe_id} as "{_sanitize_mermaid_text(p, escape_colon=False)}"')
        return actor_map, lines

    @staticmethod
    def _format_mermaid_event_lines(ev: Mapping[str, Any], actor_map: Mapping[str, str]) -> List[str]:
        raw_t_id, e_type = ev["task_id"], ev["event_type"]
        t_id = _sanitize_mermaid_text(raw_t_id)
        safe_etype = _sanitize_mermaid_text(e_type)
        agent = str(ev.get("agent") or "").strip() or "System"
        agent_id = actor_map.get(agent, agent)
        sys_id = actor_map.get("System", "System")
        payload = _parse_payload_dict(ev.get("payload"))
        if e_type == "created":
            return [f"    {sys_id}->>{agent_id}: Create {t_id}"]
        if e_type == "claimed":
            return [f"    {agent_id}->>{sys_id}: Claim lease for {t_id}"]
        if e_type == "completed":
            raw_verifier = payload.get("verifier")
            verifier = raw_verifier.strip() if isinstance(raw_verifier, str) else ""
            if verifier and verifier != agent:
                verifier_id = actor_map.get(verifier, verifier)
                return [f"    {agent_id}->>{verifier_id}: Submit {t_id} for review", f"    {verifier_id}->>{sys_id}: Verified {t_id}"]
            return [f"    {agent_id}->>{sys_id}: Completed {t_id}"]
        if e_type == "blocked":
            raw_reason = payload.get("reason")
            reason = (_sanitize_mermaid_text(raw_reason) if raw_reason is not None else "") or "unknown"
            return [f"    {agent_id}->>{sys_id}: Report blocked {t_id} ({reason})"]
        return [f"    {agent_id}->>{sys_id}: {safe_etype} {t_id}"]

    def generate_mermaid_sequence(self, task_id: Optional[str] = None) -> str:
        """Render a Mermaid sequence diagram visualizing agent handoffs."""
        events = self.get_events(task_id)
        if not events:
            return "sequenceDiagram\n    Note over System: No events recorded\n"
        participants = self._collect_mermaid_participants(events)
        actor_map, actor_lines = self._build_mermaid_actor_lines(participants)
        lines = ["sequenceDiagram", "    autonumber", *actor_lines]
        for ev in events:
            lines.extend(self._format_mermaid_event_lines(ev, actor_map))
        return "\n".join(lines) + "\n"

    @staticmethod
    def _non_negative_delta(
        end: Optional[datetime.datetime], start: Optional[datetime.datetime]
    ) -> Optional[float]:
        """Return non-negative elapsed seconds or None when clock order is inverted."""
        if not end or not start:
            return None
        delta = (end - start).total_seconds()
        return delta if delta >= 0.0 else None

    def compute_duration_metrics(self, events: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
        """Compute execution durations per task."""
        events = self.get_events() if events is None else events
        tasks_map: Dict[str, Dict[str, Optional[datetime.datetime]]] = {}

        for ev in events:
            t_id = str(ev.get("task_id") or "").strip()
            if not t_id:
                continue
            e_type = ev["event_type"]
            ts = _try_parse_iso(ev.get("timestamp"))

            if t_id not in tasks_map:
                tasks_map[t_id] = {"created": None, "claimed": None, "review": None, "completed": None}
            if ts is None:
                continue

            if e_type == "created" and not tasks_map[t_id]["created"]:
                tasks_map[t_id]["created"] = ts
            elif e_type == "claimed" and not tasks_map[t_id]["claimed"]:
                tasks_map[t_id]["claimed"] = ts
            elif e_type == "review":
                tasks_map[t_id]["review"] = ts
            elif e_type == "completed":
                tasks_map[t_id]["completed"] = ts

        metrics: List[Dict[str, Any]] = []
        for t_id, data in tasks_map.items():
            t_created = data["created"]
            t_claimed = data["claimed"]
            t_review = data["review"]
            t_completed = data["completed"]

            wait_sec = self._non_negative_delta(t_claimed, t_created)
            exec_sec = self._non_negative_delta(t_completed, t_claimed)
            review_sec = self._non_negative_delta(t_completed, t_review)
            total_sec = self._non_negative_delta(t_completed, t_created)

            entry: Dict[str, Any] = {
                "task_id": t_id,
                "wait_seconds": wait_sec,
                "exec_seconds": exec_sec,
                "total_seconds": total_sec,
            }
            if review_sec is not None:
                entry["review_seconds"] = review_sec
            metrics.append(entry)

        return metrics

    @staticmethod
    def _is_verified_completion(ev: Dict[str, Any]) -> bool:
        """Return True when a completed event carries a distinct verifier."""
        payload_d = _parse_payload_dict(ev.get("payload"))
        verifier = str(payload_d.get("verifier") or "").strip()
        implementer = str(payload_d.get("implementer") or "").strip() or str(ev.get("agent") or "").strip()
        return bool(verifier and implementer and not _is_self_approval(implementer, verifier))

    @staticmethod
    def _collect_review_wait_pairs(
        review_ts: Dict[str, datetime.datetime],
        completed_ts: Dict[str, datetime.datetime],
        created_ts: Dict[str, datetime.datetime],
    ) -> list:
        """Return non-negative (review_wait_sec, total_sec) pairs per completed task."""
        pairs = []
        for tid, r_ts in review_ts.items():
            c_ts = completed_ts.get(tid)
            cr_ts = created_ts.get(tid)
            if not (c_ts and cr_ts):
                continue
            total_sec = (c_ts - cr_ts).total_seconds()
            rev_sec = (c_ts - r_ts).total_seconds()
            if total_sec > 0.0 and rev_sec >= 0.0:
                pairs.append((rev_sec, total_sec))
        return pairs

    def _load_traps_summary(self) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Load sanitized trap registry entries and recurring blocker candidates."""
        traps_list: List[Dict[str, Any]] = []
        try:
            traps_path = self.db._resolve_blocker_traps_path() if hasattr(self.db, "_resolve_blocker_traps_path") else (self.db.rig_dir / "traps.json")
            raw_text = _read_regular_nonlink_text(traps_path, self.db.rig_dir)
            if raw_text is not None:
                traps_doc = json.loads(raw_text)
                if isinstance(traps_doc, dict) and isinstance(traps_doc.get("traps"), list):
                    traps_list = [_sanitize_trap_record(x) for x in traps_doc["traps"] if isinstance(x, Mapping)]
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            traps_list = []
        recurring = [t for t in traps_list if _safe_nonneg_int(t.get("occurrences")) >= 3 and t.get("status") != "dismissed"]
        return traps_list, recurring

    def _count_health_waivers(self, events: Sequence[Mapping[str, Any]]) -> int:
        """Count distinct tasks with approved transitional code-health waivers."""
        waived_ids: set[str] = set()
        for ev in events:
            tid = str(ev.get("task_id") or "").strip()
            if tid and ev.get("event_type") == "completed" and _parse_payload_dict(ev.get("payload")).get("health_waiver_approved"):
                waived_ids.add(tid)
        if self.db.audit_db_path.is_file():
            try:
                with self.db.get_audit_conn() as conn:
                    for row in conn.execute("SELECT DISTINCT task_id FROM audit_log WHERE action = 'code_health_waiver_approved'"):
                        if row["task_id"]:
                            waived_ids.add(str(row["task_id"]))
            except OSError:
                return len(waived_ids)
        return len(waived_ids)

    def _load_deduped_tasks(self) -> List[Dict[str, Any]]:
        tasks_by_id: Dict[str, Dict[str, Any]] = {}
        if not self.db.queue_db_path.is_file():
            return []
        with self.db.get_queue_conn() as conn:
            raw_tasks = [dict(r) for r in conn.execute("SELECT * FROM tasks")] if conn.execute("PRAGMA table_info(tasks)").fetchall() else []
        for r in raw_tasks:
            tid = r.get("id") if r.get("id") is not None and str(r.get("id")).strip() else r.get("task_id")
            clean_tid = str(tid).strip() if tid is not None else ""
            if not clean_tid:
                continue
            if clean_tid in tasks_by_id:
                merged = tasks_by_id[clean_tid]
                for k, v in r.items():
                    if v is not None and (not isinstance(v, str) or v.strip()):
                        merged[k] = v
                merged["id"] = clean_tid
            else:
                tasks_by_id[clean_tid] = {**r, "id": clean_tid}
        return list(tasks_by_id.values())

    @staticmethod
    def _index_lifecycle_events(events: Sequence[Mapping[str, Any]]) -> Tuple[set[str], Dict[str, datetime.datetime], Dict[str, datetime.datetime], Dict[str, List[datetime.datetime]], Dict[str, datetime.datetime]]:
        completed_event_ids: set[str] = set()
        completed_ts: Dict[str, datetime.datetime] = {}
        created_ts: Dict[str, datetime.datetime] = {}
        claimed_ts: Dict[str, List[datetime.datetime]] = {}
        review_ts: Dict[str, datetime.datetime] = {}
        for ev in events:
            t_id = str(ev.get("task_id") or "").strip()
            ev_type = ev.get("event_type")
            if t_id and ev_type == "completed":
                completed_event_ids.add(t_id)
            ts = _try_parse_iso(ev.get("timestamp"))
            if not t_id or ts is None:
                continue
            if ev_type == "created" and t_id not in created_ts:
                created_ts[t_id] = ts
            elif ev_type == "claimed":
                claimed_ts.setdefault(t_id, []).append(ts)
            elif ev_type == "review":
                review_ts[t_id] = ts
            elif ev_type == "completed":
                completed_ts[t_id] = ts
        return completed_event_ids, completed_ts, created_ts, claimed_ts, review_ts

    @staticmethod
    def _partition_leaf_tasks(all_tasks: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        referenced_parents = {
            str(t["parent_id"]).strip()
            for t in all_tasks
            if t.get("parent_id") and str(t["parent_id"]).strip() and str(t["parent_id"]).strip() != str(t.get("id") or "").strip()
        }
        epic_types = ("epic", "stigmerig_coordinator")
        return [
            t for t in all_tasks
            if str(t.get("type") or "").strip().lower() not in epic_types
            and str(t.get("archetype") or "").strip().lower() not in epic_types
            and str(t.get("id") or "").strip() not in referenced_parents
        ]

    @staticmethod
    def _is_overprovisioned_verify_event(
        ev: Mapping[str, Any],
        tid: str,
        task_arch_map: Mapping[str, str],
        verify_only_arch: set[str],
        frontier_tokens: Sequence[Any],
    ) -> bool:
        if ev.get("event_type") not in ("claimed", "review", "review_submitted", "completed"):
            return False
        payload_d = _parse_payload_dict(ev.get("payload"))
        raw_m = payload_d.get("model_id") or ev.get("model_id")
        if not (raw_m and str(raw_m).strip()):
            return False
        seat_val = str(payload_d.get("seat") or ev.get("seat") or "").strip().lower()
        eff_arch = seat_val if seat_val in verify_only_arch else task_arch_map.get(tid, seat_val)
        raw_low = str(raw_m).lower()
        return eff_arch in verify_only_arch and any(str(tok).lower() in raw_low for tok in frontier_tokens)

    @staticmethod
    def _record_leaf_claim(ev: Mapping[str, Any], tid: str, claimants: Dict[str, set[str]], force_ids: set[str]) -> None:
        if _is_system_bookkeeping_event(ev):
            return
        actor = str(ev.get("agent") or "").strip().lower()
        if actor:
            claimants.setdefault(tid, set()).add(actor)
        if _has_force_claimed_marker(ev.get("payload")) or _has_force_claimed_marker(ev.get("message")):
            force_ids.add(tid)

    def _collect_leaf_event_signals(
        self,
        events: Sequence[Mapping[str, Any]],
        leaf_tasks: Sequence[Dict[str, Any]],
        verify_only_arch: set[str],
        frontier_tokens: Sequence[Any],
    ) -> Tuple[Dict[str, set[str]], set[str], set[str], set[str], set[str]]:
        task_arch_map = {t["id"]: str(t.get("archetype") or "").strip().lower() for t in leaf_tasks}
        leaf_ids = set(task_arch_map)
        claimants: Dict[str, set[str]] = {}
        blocked_ids: set[str] = set()
        force_claimed_ids: set[str] = set()
        verified_ids: set[str] = set()
        over_ids: set[str] = set()
        for ev in events:
            tid = str(ev.get("task_id") or "").strip()
            if not tid or tid not in leaf_ids:
                continue
            if self._is_overprovisioned_verify_event(ev, tid, task_arch_map, verify_only_arch, frontier_tokens):
                over_ids.add(tid)
            ev_type = ev.get("event_type")
            if ev_type == "claimed":
                self._record_leaf_claim(ev, tid, claimants, force_claimed_ids)
            elif ev_type == "blocked" and not _is_system_bookkeeping_event(ev):
                blocked_ids.add(tid)
            elif ev_type == "completed" and self._is_verified_completion(ev):
                verified_ids.add(tid)
        return claimants, blocked_ids, force_claimed_ids, verified_ids, over_ids

    @staticmethod
    def _classify_wave_intervals(intervals: Sequence[Tuple[datetime.datetime, datetime.datetime, Any]], n_children: int) -> Dict[str, Any]:
        wave_sizes: List[int] = []
        min_start: Optional[datetime.datetime] = None
        max_end: Optional[datetime.datetime] = None
        count = 0
        for start_dt, end_dt, _ in intervals:
            if max_end is None or min_start is None:
                min_start, max_end, count = start_dt, end_dt, 1
            elif start_dt >= max_end and start_dt > min_start:
                wave_sizes.append(count)
                min_start, max_end, count = start_dt, end_dt, 1
            else:
                count += 1
                max_end = max(max_end, end_dt)
        if count > 0:
            wave_sizes.append(count)
        depth = len(wave_sizes)
        width = max(wave_sizes) if wave_sizes else 0
        topo = "single" if n_children <= 1 else ("concurrent" if depth == 1 else ("linear" if width == 1 else "hybrid_dag"))
        return {"total_tasks": n_children, "phase_depth": depth, "max_wave_width": width, "topology_class": topo}

    @classmethod
    def _summarize_epic_wave_topologies(
        cls,
        leaf_tasks: Sequence[Dict[str, Any]],
        created_ts: Dict[str, datetime.datetime],
        claimed_ts: Dict[str, List[datetime.datetime]],
        completed_ts: Dict[str, datetime.datetime],
    ) -> Dict[str, Dict[str, Any]]:
        grouped: Dict[str, List[Dict[str, Any]]] = {}
        for t in leaf_tasks:
            parent_id = str(t.get("parent_id") or "").strip()
            if parent_id and parent_id != str(t.get("id") or "").strip():
                grouped.setdefault(parent_id, []).append(t)
        return {
            pid: cls._classify_wave_intervals(_build_epic_wave_intervals(children, created_ts, claimed_ts, completed_ts), len(children))
            for pid, children in sorted(grouped.items())
        }

    @staticmethod
    def _summarize_diff_metrics(diff_by_task: Mapping[str, Mapping[str, int]], max_diff_lines: int) -> Dict[str, Any]:
        task_diffs = {tid: m["lines_added"] + m["lines_deleted"] for tid, m in diff_by_task.items()}
        oversized = sorted(tid for tid, dl in task_diffs.items() if dl > max_diff_lines)
        return {
            "lines_added_total": sum(m["lines_added"] for m in diff_by_task.values()),
            "lines_deleted_total": sum(m["lines_deleted"] for m in diff_by_task.values()),
            "net_loc_delta_total": sum(m["net_loc_delta"] for m in diff_by_task.values()),
            "files_deleted_total": sum(m["files_deleted"] for m in diff_by_task.values()),
            "subtractive_task_count": sum(1 for m in diff_by_task.values() if m["net_loc_delta"] < 0),
            "max_task_diff_lines": max(task_diffs.values(), default=0),
            "oversized_diff_tasks": oversized,
            "oversized_diff_count": len(oversized),
        }

    @staticmethod
    def _completed_leaf_ids(leaf_tasks: Sequence[Dict[str, Any]], completed_dur: set[str], completed_ev: set[str]) -> set[str]:
        return {
            t["id"]
            for t in leaf_tasks
            if " ".join(str(t.get("status") or "").split()).lower() in _COMPLETED_TASK_STATUSES
            or t["id"] in completed_dur
            or t["id"] in completed_ev
        }

    @staticmethod
    def _compute_rework_round_stats(leaf_tasks: Sequence[Dict[str, Any]]) -> Tuple[set[str], int]:
        ids: set[str] = set()
        total = 0
        for task in leaf_tasks:
            rounds = int(task.get("rework_rounds") or 0)
            if rounds > 0:
                ids.add(str(task.get("id")))
                total += rounds
        return ids, total

    def _compute_review_and_rework(
        self,
        leaf_tasks: Sequence[Dict[str, Any]],
        events: Sequence[Mapping[str, Any]],
        review_ts: Dict[str, datetime.datetime],
        completed_ts: Dict[str, datetime.datetime],
        created_ts: Dict[str, datetime.datetime],
        rig_cfg: Mapping[str, Any],
    ) -> Dict[str, Any]:
        total_tasks = len(leaf_tasks)
        verify_only_arch = {a.strip().lower() for a in VERIFY_ONLY_ARCHETYPES}
        verify_only_count = sum(1 for t in leaf_tasks if str(t.get("archetype") or "").strip().lower() in verify_only_arch)
        verify_only_ratio = round(verify_only_count / total_tasks, 4) if total_tasks > 0 else 0.0
        self_overrides = sum(1 for ev in events if ev.get("event_type") == "self_execution_override")
        frontier_tokens = rig_cfg.get("frontier_model_tokens") or DEFAULT_FRONTIER_MODEL_TOKENS
        claimants, blocked_ids, force_ids, verified_ids, over_ids = self._collect_leaf_event_signals(events, leaf_tasks, verify_only_arch, frontier_tokens)
        pending_review = sum(1 for t in leaf_tasks if str(t.get("status") or "").strip().lower() == "review")
        wait_pairs = self._collect_review_wait_pairs(review_ts, completed_ts, created_ts)
        review_wait_ratio = round(sum(r for r, _ in wait_pairs) / sum(t for _, t in wait_pairs), 4) if wait_pairs else 0.0
        review_cap = rig_cfg["max_pending_review"] if rig_cfg.get("max_pending_review") is not None else 3
        rework_round_ids, rework_rounds_total = self._compute_rework_round_stats(leaf_tasks)
        rework_tasks = len({tid for tid, a in claimants.items() if len(a) >= 2} | blocked_ids | force_ids | rework_round_ids)
        return {
            "verify_only_count": verify_only_count, "verify_only_ratio": verify_only_ratio,
            "self_overrides": self_overrides, "verified_ids": verified_ids, "over_ids": over_ids,
            "pending_review": pending_review, "review_wait_ratio": review_wait_ratio,
            "review_bottleneck_alert": bool(pending_review >= review_cap or review_wait_ratio > 0.40),
            "rework_tasks": rework_tasks,
            "rework_rounds_total": rework_rounds_total,
            "ceremony_ratio": round((verify_only_count + self_overrides) / total_tasks, 4) if total_tasks > 0 else 0.0,
            "rework_rate": round(rework_tasks / total_tasks, 4) if total_tasks > 0 else 0.0,
        }

    def compute_topology_and_dmv_metrics(self, events: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """Compute wave topology shapes, verifier overhead ratios, and blocker trap summaries."""
        all_tasks = self._load_deduped_tasks()
        events = self.get_events() if events is None else events
        completed_ev, completed_ts, created_ts, claimed_ts, review_ts = self._index_lifecycle_events(events)
        completed_dur = {tid for tid in completed_ts if tid in created_ts or tid in claimed_ts}
        leaf_tasks = self._partition_leaf_tasks(all_tasks)
        total_tasks = len(leaf_tasks)
        completed_ids = self._completed_leaf_ids(leaf_tasks, completed_dur, completed_ev)
        completed_tasks = len(completed_ids)
        rig_cfg = self.db._load_rig_config()
        rr = self._compute_review_and_rework(leaf_tasks, events, review_ts, completed_ts, created_ts, rig_cfg)
        diff_summary = self._summarize_diff_metrics(self._collect_diff_metrics_by_task(events, leaf_ids={t["id"] for t in leaf_tasks}), rig_cfg.get("max_diff_lines", 400))
        ratios = self._compute_ceremony_and_token_ratios(events, rr["verify_only_count"], completed_tasks, diff_summary["lines_added_total"], diff_summary["lines_deleted_total"])
        reason_counts = _collect_blocked_reasons(events)
        traps_list, recurring = self._load_traps_summary()
        over_ids = rr["over_ids"]
        return {
            "total_tasks": total_tasks, "total_records": len(all_tasks), "completed_tasks": completed_tasks,
            "verify_only_tasks": rr["verify_only_count"], "verify_only_ratio": rr["verify_only_ratio"],
            "dmv_alert": rr["verify_only_ratio"] > 0.30, "self_execution_overrides": rr["self_overrides"],
            "ceremony_ratio": rr["ceremony_ratio"], **ratios, "rework_tasks": rr["rework_tasks"], "rework_rate": rr["rework_rate"],
            "rework_rounds_total": rr["rework_rounds_total"],
            "waiting_human_tasks": _count_waiting_human_tasks(leaf_tasks), "pushback_override_rate": _query_pushback_override_rate(self.db),
            "pending_review_tasks": rr["pending_review"], "review_wait_ratio": rr["review_wait_ratio"],
            "review_bottleneck_alert": rr["review_bottleneck_alert"],
            "unverified_completion_rate": round(len(completed_ids - rr["verified_ids"]) / completed_tasks, 4) if completed_tasks > 0 else 0.0,
            "tier_overprovisioned_count": len(over_ids), "tier_overprovisioned_tasks": sorted(over_ids), "tier_overprovisioned_alert": bool(over_ids),
            **diff_summary, "health_waiver_count": self._count_health_waivers(events),
            "epics": self._summarize_epic_wave_topologies(leaf_tasks, created_ts, claimed_ts, completed_ts),
            "blocked_reasons": {"by_reason": reason_counts, "total_blocked_events": sum(reason_counts.values()), "total_traps": len(traps_list), "recurring_candidates": recurring},
        }

    def _compute_ceremony_and_token_ratios(
        self,
        events: Sequence[Mapping[str, Any]],
        verify_only_count: int,
        completed_tasks: int,
        lines_added_total: int,
        lines_deleted_total: int,
    ) -> Dict[str, float]:
        """Compute ceremony-to-velocity ratio and estimated tokens per merged task."""
        if completed_tasks <= 0:
            return {"ceremony_to_velocity_ratio": 0.0, "tokens_per_merged_task": 0.0}
        ceremony_events = sum(1 for ev in events if ev.get("event_type") in ("review", "review_submitted", "self_execution_override"))
        ceremony_to_velocity = round((ceremony_events + verify_only_count) / completed_tasks, 4)
        payload_chars = sum(len(str(ev.get("payload") or "")) for ev in events)
        est_tokens = (payload_chars // 4) + (lines_added_total + lines_deleted_total) * 10
        return {"ceremony_to_velocity_ratio": ceremony_to_velocity, "tokens_per_merged_task": round(est_tokens / completed_tasks, 2)}

    @staticmethod
    def _extract_event_diff_metrics(ev: Mapping[str, Any]) -> Optional[Dict[str, int]]:
        ev_type_low = str(ev.get("event_type") or "").strip().lower()
        if ev_type_low not in ("completed", "diff_metrics"):
            return None
        payload_d = _parse_payload_dict(ev.get("payload"))
        raw_dm = payload_d.get("diff_metrics")
        if raw_dm is None and ev_type_low == "diff_metrics" and payload_d:
            raw_dm = payload_d
        if not isinstance(raw_dm, dict):
            return None
        try:
            return _validate_diff_metrics(raw_dm)
        except ValueError:
            return None

    def _collect_diff_metrics_by_task(
        self,
        events: Sequence[Mapping[str, Any]],
        leaf_ids: Optional[set[str]] = None,
    ) -> Dict[str, Dict[str, int]]:
        """Collect validated diff_metrics per task in chronological completion order."""
        completed_ids = {
            str(ev.get("task_id") or "").strip()
            for ev in events
            if ev.get("event_type") == "completed" and str(ev.get("task_id") or "").strip()
        }
        out: Dict[str, Dict[str, int]] = {}
        for ev in events:
            tid = str(ev.get("task_id") or "").strip()
            if not tid or tid not in completed_ids or (leaf_ids is not None and tid not in leaf_ids):
                continue
            norm_dm = self._extract_event_diff_metrics(ev)
            if norm_dm is not None:
                out.pop(tid, None)
                out[tid] = norm_dm
        return out

    def _build_band_series(
        self,
        shared_events: Sequence[Mapping[str, Any]],
        shared_durations: Sequence[Mapping[str, Any]],
    ) -> Dict[str, Sequence[float | int]]:
        exec_series = [item["exec_seconds"] for item in shared_durations if item.get("exec_seconds") is not None and not isinstance(item.get("exec_seconds"), bool)]
        review_series = [item["review_seconds"] for item in shared_durations if item.get("review_seconds") is not None and not isinstance(item.get("review_seconds"), bool)]
        diff_by_task = self._collect_diff_metrics_by_task(shared_events, leaf_ids=None)
        return {
            "exec_seconds": exec_series,
            "review_seconds": review_series,
            "diff_lines": [m["lines_added"] + m["lines_deleted"] for m in diff_by_task.values()],
            "net_loc_delta": [m["net_loc_delta"] for m in diff_by_task.values()],
        }

    def evaluate_control_bands(
        self,
        events: Optional[List[Dict[str, Any]]] = None,
        durations: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Evaluate Western Electric control bands across task duration and diff metrics."""
        shared_events = self.get_events() if events is None else events
        shared_durations = self.compute_duration_metrics(shared_events) if durations is None else durations
        series_by_metric = self._build_band_series(shared_events, shared_durations)
        cb_cfg = self.db._load_rig_config().get("control_bands") or {}
        tier_rank = {"insufficient_data": 0, "normal": 1, "1sigma": 2, "2sigma": 3, "3sigma": 4}
        metrics_out: Dict[str, Dict[str, Any]] = {}
        breached_metrics: List[str] = []
        highest_tier = "insufficient_data"
        for metric_name in BAND_METRICS:
            raw_m_cfg = cb_cfg.get(metric_name) if isinstance(cb_cfg, Mapping) else None
            m_cfg = raw_m_cfg if isinstance(raw_m_cfg, Mapping) else {}
            default_dir = "both" if metric_name == "net_loc_delta" else "upper"
            result = evaluate_western_electric_bands(
                series_by_metric.get(metric_name, []),
                window=m_cfg.get("window", 20),
                min_samples=m_cfg.get("min_samples", 8),
                direction=m_cfg.get("direction", default_dir),
                rules=m_cfg.get("rules", "western_electric"),
            )
            metrics_out[metric_name] = result
            tier = result["tier"]
            if tier_rank[tier] > tier_rank[highest_tier]:
                highest_tier = tier
            if tier in ("1sigma", "2sigma", "3sigma"):
                breached_metrics.append(metric_name)
        return {
            "highest_tier": highest_tier,
            "recommended_action": BAND_ACTION_MAP[highest_tier],
            "breached_metrics": breached_metrics,
            "metrics": metrics_out,
        }

    def generate_bands_markdown(self, events: Optional[List[Dict[str, Any]]] = None) -> str:
        """Render statistical control band evaluation summary in markdown."""
        report = self.evaluate_control_bands(events=events)
        breached = ", ".join(f"`{_escape_md_code(m)}`" for m in report["breached_metrics"]) or "none"
        lines = [
            "# Telemetry Statistical Control Bands",
            "",
            f"- **Highest Tier**: `{_escape_md_code(report['highest_tier'])}`",
            f"- **Recommended Action**: `{_escape_md_code(report['recommended_action'])}`",
            f"- **Breached Metrics**: {breached}",
            "",
            "| Metric | Status | Samples | Mean | Stdev | Latest | Z-Score | Tier | Action | Triggered Rules |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
        for metric_name, res in report["metrics"].items():
            mean_s = f"{res['mean']:.4f}" if res["mean"] is not None else "-"
            stdev_s = f"{res['stdev']:.4f}" if res["stdev"] is not None else "-"
            latest_s = f"{res['latest']:.4f}" if res["latest"] is not None else "-"
            z_s = f"{res['z_score']:.4f}" if res["z_score"] is not None else "-"
            rules_s = ", ".join(f"`{_escape_md_code(r)}`" for r in res["triggered_rules"]) or "-"
            lines.append(
                f"| `{_escape_md_code(metric_name)}` | {_escape_md_cell(res['status'])} | "
                f"{res['sample_count']} | {mean_s} | {stdev_s} | {latest_s} | {z_s} | "
                f"`{_escape_md_code(res['tier'])}` | `{_escape_md_code(res['action'])}` | {rules_s} |"
            )
        return "\n".join(lines) + "\n"

    def compute_token_usage_metrics(self) -> Dict[str, Any]:
        """Return read-only provider-agnostic token and cost usage rollups."""
        getter = getattr(self.db, "get_task_usage_summary", None)
        if callable(getter):
            return getter()
        return {"totals": {"records": 0, "tokens_in": 0, "tokens_out": 0, "total_tokens": 0, "cost_usd": 0.0, "duration_ms": 0}, "by_task": {}, "by_epic": {}}

    def evaluate_budget_status(self, *, strict: bool = False) -> Dict[str, Any]:
        """Evaluate recorded spend against optional rig.json budgets envelope."""
        from stigmerig.db_helpers import load_budget_envelope
        from stigmerig.rules import evaluate_budget_envelope

        totals = self.compute_token_usage_metrics().get("totals") or {}
        spent_tokens = int(totals.get("total_tokens") or 0)
        spent_usd = float(totals.get("cost_usd") or 0.0)
        try:
            envelope = load_budget_envelope(self.db.rig_dir, fail_closed=True)
        except (OSError, ValueError) as exc:
            payload = {
                "status": "error",
                "recommended_action": "halt",
                "spent_tokens": spent_tokens,
                "spent_usd": spent_usd,
                "token_ratio": 0.0,
                "cost_ratio": 0.0,
                "reason": f"Budget envelope unavailable: {type(exc).__name__}",
            }
            if strict:
                payload["strict"] = True
            return payload
        if envelope is None:
            payload: Dict[str, Any] = {
                "status": "unconfigured",
                "recommended_action": "proceed",
                "spent_tokens": spent_tokens,
                "spent_usd": spent_usd,
                "token_ratio": 0.0,
                "cost_ratio": 0.0,
                "reason": "No budgets section configured in rig.json",
            }
        else:
            verdict = evaluate_budget_envelope(spent_tokens, spent_usd, envelope)
            payload = {
                "status": verdict.status,
                "recommended_action": verdict.recommended_action,
                "spent_tokens": spent_tokens,
                "spent_usd": spent_usd,
                "max_tokens": envelope.max_tokens,
                "max_usd": envelope.max_usd,
                "warn_ratio": envelope.warn_ratio,
                "token_ratio": verdict.token_ratio,
                "cost_ratio": verdict.cost_ratio,
                "reason": verdict.reason,
            }
        if strict:
            payload["strict"] = True
        return payload

    def _build_mcp_rbac_otel_span(self) -> Optional[Dict[str, Any]]:
        import hashlib

        summary = self.summarize_mcp_rbac()
        if not summary["enabled"] and summary["total"] <= 0:
            return None
        ts = str(summary.get("updated_at") or utc_now_iso())
        span_id = hashlib.sha256(f"mcp_rbac:{ts}:{summary['allow']}:{summary['deny']}".encode("utf-8")).hexdigest()[:16]
        return {
            "spanId": span_id,
            "name": "stigmerig.mcp_rbac",
            "startTime": ts,
            "durationMs": 0,
            "attributes": [
                {"key": "stigmerig.mcp_rbac.enabled", "value": {"boolValue": bool(summary["enabled"])}},
                {"key": "stigmerig.mcp_rbac.allow_count", "value": {"intValue": int(summary["allow"])}},
                {"key": "stigmerig.mcp_rbac.deny_count", "value": {"intValue": int(summary["deny"])}},
                {"key": "stigmerig.mcp_rbac.total_count", "value": {"intValue": int(summary["total"])}},
                {"key": "stigmerig.mcp_rbac.deny_rate", "value": {"doubleValue": float(summary["deny_rate"])}},
                {"key": "stigmerig.mcp_rbac.status", "value": {"stringValue": "enabled" if summary["enabled"] else "disabled"}},
            ],
        }

    def _build_audit_chain_otel_span(self) -> Optional[Dict[str, Any]]:
        import hashlib

        if not self.db.audit_db_path.is_file():
            return None
        detail = self.db.verify_audit_chain_detailed()
        ts = utc_now_iso()
        root_hex = str(detail.get("merkle_root") or "")
        span_id = hashlib.sha256(f"audit_chain:{ts}:{detail['entries']}:{root_hex}".encode("utf-8")).hexdigest()[:16]
        return {
            "spanId": span_id,
            "name": "stigmerig.audit_chain",
            "startTime": ts,
            "durationMs": 0,
            "attributes": [
                {"key": "stigmerig.audit_chain.ok", "value": {"boolValue": bool(detail["ok"])}},
                {"key": "stigmerig.audit_chain.entries", "value": {"intValue": int(detail["entries"])}},
                {"key": "stigmerig.audit_chain.merkle_root_prefix", "value": {"stringValue": root_hex[:32]}},
                {"key": "stigmerig.audit_chain.status", "value": {"stringValue": "valid" if detail["ok"] else "broken"}},
            ],
        }

    def export_otel_genai_spans(self, *, include_governance: bool = False) -> Dict[str, Any]:
        """Export read-only OTLP-compatible GenAI semantic spans (and optional governance spans)."""
        spans: List[Dict[str, Any]] = []
        if self.db.queue_db_path.is_file():
            with self.db.get_queue_conn() as conn:
                has_tbl = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='task_usage'").fetchone()
                rows = (
                    conn.execute(
                        "SELECT u.id, u.task_id, u.stage, u.model, u.tokens_in, u.tokens_out, "
                        "u.cost_usd, u.duration_ms, u.agent, u.created_at, t.parent_id "
                        "FROM task_usage u LEFT JOIN tasks t ON t.id = u.task_id ORDER BY u.id ASC"
                    ).fetchall()
                    if has_tbl
                    else []
                )
            for r in rows:
                attrs: List[Dict[str, Any]] = [
                    {"key": "stigmerig.task_id", "value": {"stringValue": str(r["task_id"])}},
                    {"key": "stigmerig.epic_id", "value": {"stringValue": str(r["parent_id"] or r["task_id"])}},
                    {"key": "stigmerig.stage", "value": {"stringValue": str(r["stage"])}},
                    {"key": "gen_ai.usage.input_tokens", "value": {"intValue": int(r["tokens_in"] or 0)}},
                    {"key": "gen_ai.usage.output_tokens", "value": {"intValue": int(r["tokens_out"] or 0)}},
                ]
                if r["model"]:
                    attrs.append({"key": "gen_ai.request.model", "value": {"stringValue": str(r["model"])}})
                if r["cost_usd"] is not None:
                    attrs.append({"key": "gen_ai.usage.cost_usd", "value": {"doubleValue": float(r["cost_usd"])}})
                if r["agent"]:
                    attrs.append({"key": "stigmerig.agent", "value": {"stringValue": str(r["agent"])}})
                spans.append({
                    "spanId": f"{int(r['id']):016x}",
                    "name": f"stigmerig.{r['stage']}",
                    "startTime": str(r["created_at"]),
                    "durationMs": int(r["duration_ms"] or 0),
                    "attributes": attrs,
                })
        if include_governance:
            for gov_span in (self._build_mcp_rbac_otel_span(), self._build_audit_chain_otel_span()):
                if gov_span is not None:
                    spans.append(gov_span)
        return {
            "resourceSpans": [{
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "stigmerig"}}]},
                "scopeSpans": [{"scope": {"name": "stigmerig.telemetry.genai"}, "spans": spans}],
            }]
        }

    def compute_mcp_rbac_metrics(self) -> Dict[str, Any]:
        """Read opt-in aggregate MCP RBAC counters without importing mcp_* modules."""
        return _read_mcp_rbac_stats_dir(Path(self.db.rig_dir))

    def summarize_mcp_rbac(self, top_n: int = 5, *, strict: bool = False) -> Dict[str, Any]:
        """Return concise MCP RBAC allow/deny rollup with top-N denied items."""
        return summarize_mcp_rbac_dir(Path(self.db.rig_dir), top_n=top_n, strict=strict)

    @staticmethod
    def _summarize_durations(durations: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
        """Compute compact count and nearest-rank exec_seconds percentiles."""
        execs = sorted(float(m["exec_seconds"]) for m in durations if m.get("exec_seconds") is not None)
        if not execs:
            return {"count": len(durations), "p50": None, "p90": None, "p99": None}

        def _pct(q: float) -> float:
            idx = max(0, min(len(execs) - 1, int((q * len(execs) + 0.9999999) - 1)))
            return round(execs[idx], 2)

        return {"count": len(durations), "p50": _pct(0.50), "p90": _pct(0.90), "p99": _pct(0.99)}

    def export_metrics_json(self, *, include_durations: bool = False) -> Dict[str, Any]:
        """Export structured duration summary, governance, topology, and blocker metrics."""
        events = self.get_events()
        durations = self.compute_duration_metrics(events)
        payload: Dict[str, Any] = {
            "durations_summary": self._summarize_durations(durations),
            "governance_and_topology": self.compute_topology_and_dmv_metrics(events),
            "control_bands": self.evaluate_control_bands(events=events, durations=durations),
            "token_usage": self.compute_token_usage_metrics(),
            "budget_status": self.evaluate_budget_status(),
            "mcp_rbac": self.compute_mcp_rbac_metrics(),
        }
        if include_durations:
            payload["durations"] = durations
        return payload

    def _render_compact_metrics_md(self, metrics: Sequence[Mapping[str, Any]], gov: Mapping[str, Any]) -> str:
        """Render L1 telemetry summary shrinking populated-rig default output >80%."""
        execs = [float(m["exec_seconds"]) for m in metrics if m.get("exec_seconds") is not None]
        avg_exec = round(sum(execs) / len(execs), 1) if execs else 0.0
        lines = [
            "# Telemetry L1 Summary (`--raw` for full tables)",
            f"- **Timed Tasks**: {len(metrics)} (avg exec={avg_exec:.1f}s) | **Leaf Tasks**: {gov['completed_tasks']}/{gov['total_tasks']} completed",
            f"- **Verify-Only Ratio (`verify_only_ratio`)**: {gov['verify_only_ratio']:.4f} (`dmv_alert`: `{gov['dmv_alert']}`) | **Ceremony/Velocity**: {gov['ceremony_to_velocity_ratio']:.4f} | **Tokens/Task**: {gov['tokens_per_merged_task']:.1f}",
            f"- **Pending Review Tasks (`pending_review_tasks`)**: {gov['pending_review_tasks']} (`review_bottleneck_alert`: `{gov['review_bottleneck_alert']}`) | **Review Wait Ratio (`review_wait_ratio`)**: {gov['review_wait_ratio']:.4f}",
            f"- **Unverified Completion Rate (`unverified_completion_rate`)**: {gov['unverified_completion_rate']:.4f} | **Rework**: {gov['rework_rate']:.4f} | **Epics**: {len(gov['epics'])} | **Traps**: {gov['blocked_reasons']['total_traps']}",
        ]
        usage = self.compute_token_usage_metrics().get("totals") or {}
        if int(usage.get("total_tokens") or 0) > 0:
            lines.append(
                f"- **Recorded Usage**: {usage['total_tokens']} tokens (in={usage['tokens_in']}, out={usage['tokens_out']}) | **Cost**: ${usage['cost_usd']:.4f} | **Records**: {usage['records']}"
            )
        return "\n".join(lines) + "\n"

    def generate_metrics_markdown(self, events: Optional[List[Dict[str, Any]]] = None, *, raw: bool = True) -> str:
        """Render task durations and governance summary in markdown."""
        shared_events = self.get_events() if events is None else events
        metrics = (
            self.compute_duration_metrics(shared_events)
            if inspect.signature(self.compute_duration_metrics).parameters
            else self.compute_duration_metrics()
        )
        gov = (
            self.compute_topology_and_dmv_metrics(shared_events)
            if inspect.signature(self.compute_topology_and_dmv_metrics).parameters
            else self.compute_topology_and_dmv_metrics()
        )
        if not raw:
            return self._render_compact_metrics_md(metrics, gov)
        return self._render_full_metrics_md(metrics, gov)

    def _render_full_metrics_md(self, metrics: Sequence[Mapping[str, Any]], gov: Mapping[str, Any]) -> str:
        """Render full per-task duration, epic topology, and trap tables."""
        lines = [
            "# Task Concurrency & Duration Metrics",
            "",
            "| Task ID | Wait Time (s) | Execution Time (s) | Total Duration (s) |",
            "| :--- | :--- | :--- | :--- |",
        ]
        for m in metrics:
            w = f"{m['wait_seconds']:.1f}" if m['wait_seconds'] is not None else "-"
            e = f"{m['exec_seconds']:.1f}" if m['exec_seconds'] is not None else "-"
            t = f"{m['total_seconds']:.1f}" if m['total_seconds'] is not None else "-"
            lines.append(f"| `{_escape_md_code(m['task_id'])}` | {w} | {e} | {t} |")
        lines.extend([
            "",
            "## Governance, Topology & Blocker Summary",
            "",
            f"- **Leaf Tasks**: {gov['completed_tasks']} / {gov['total_tasks']} completed ({gov['total_records']} total records)",
            f"- **Verify-Only Ratio (`verify_only_ratio`)**: {gov['verify_only_ratio']:.4f} (`dmv_alert`: `{gov['dmv_alert']}`)",
            f"- **Ceremony Ratio (`ceremony_ratio`)**: {gov['ceremony_ratio']:.4f} (overrides: {gov['self_execution_overrides']})",
            f"- **Ceremony-to-Velocity Ratio (`ceremony_to_velocity_ratio`)**: {gov['ceremony_to_velocity_ratio']:.4f} (`tokens_per_merged_task`: `{gov['tokens_per_merged_task']:.2f}`)",
            f"- **Rework Rate (`rework_rate`)**: {gov['rework_rate']:.4f} ({gov['rework_tasks']} / {gov['total_tasks']} leaf tasks)",
            f"- **Pending Review Tasks (`pending_review_tasks`)**: {gov['pending_review_tasks']} (`review_bottleneck_alert`: `{gov['review_bottleneck_alert']}`)",
            f"- **Review Wait Ratio (`review_wait_ratio`)**: {gov['review_wait_ratio']:.4f}",
            f"- **Unverified Completion Rate (`unverified_completion_rate`)**: {gov['unverified_completion_rate']:.4f}",
            f"- **Recorded Traps**: {gov['blocked_reasons']['total_traps']} total, {len(gov['blocked_reasons']['recurring_candidates'])} recurring candidates",
            f"- **Tier Over-Provisioned Verifiers (`tier_overprovisioned_count`)**: {gov['tier_overprovisioned_count']} (`tier_overprovisioned_alert`: `{gov['tier_overprovisioned_alert']}`)",
            f"- **Subtractive Tasks (`subtractive_task_count`)**: {gov['subtractive_task_count']} (`net_loc_delta_total`: `{gov['net_loc_delta_total']:+d}`, `+{gov['lines_added_total']}` / `-{gov['lines_deleted_total']}`, files deleted: `{gov['files_deleted_total']}`)",
        ])
        self._append_epics_and_traps_md(lines, gov)
        return "\n".join(lines) + "\n"

    def _append_epics_and_traps_md(self, lines: List[str], gov: Mapping[str, Any]) -> None:
        if gov["epics"]:
            lines.extend(["", "### Epic Wave Shapes", "", "| Epic ID | Leaf Tasks | Phase Depth | Max Wave Width | Topology Class |", "| :--- | :--- | :--- | :--- | :--- |"])
            for epic_id, info in gov["epics"].items():
                lines.append(f"| `{_escape_md_code(epic_id)}` | {info['total_tasks']} | {info['phase_depth']} | {info['max_wave_width']} | `{_escape_md_code(info['topology_class'])}` |")
        if recurring := gov["blocked_reasons"]["recurring_candidates"]:
            lines.extend(["", "### Recurring Blocker Traps", "", "| Trap ID | Occurrences | Trigger Pattern | Reason |", "| :--- | :--- | :--- | :--- |"])
            for trap in recurring:
                lines.append(f"| `{_escape_md_cell(trap.get('id') or '-')}` | {int(trap.get('occurrences') or 0)} | `{_escape_md_cell(trap.get('trigger_pattern') or '')}` | {_escape_md_cell(trap.get('reason') or '')} |")


_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _safe_telemetry_str(raw: Any, *, max_len: int = 256, default: str = "") -> str:
    if raw is None:
        return default
    s = "".join(ch for ch in str(raw) if ch.isprintable() and ord(ch) >= 32 and ord(ch) != 127).strip()
    if not s:
        return default
    if _RBAC_SECRET_RE.search(s):
        return "<redacted>"
    return s[:max_len]


def _safe_iso_str(raw_ts: Any) -> Optional[str]:
    ts = _sanitize_rbac_updated_at(raw_ts)
    if ts is not None:
        return ts
    if isinstance(raw_ts, str):
        clean = raw_ts.strip()
        if _ISO_DATE_RE.fullmatch(clean):
            try:
                datetime.date.fromisoformat(clean)
                return clean
            except ValueError:
                return None
    return None


def _sanitize_trap_record(raw: Mapping[str, Any]) -> Dict[str, Any]:
    raw_id = raw.get("id") if raw.get("id") is not None else raw.get("trap_id")
    raw_reason = raw.get("reason") if raw.get("reason") is not None else raw.get("forbidden_claim_or_action")
    rec: Dict[str, Any] = {
        "id": _safe_telemetry_str(raw_id, max_len=64),
        "title": _safe_telemetry_str(raw.get("title"), max_len=160),
        "reason": _safe_telemetry_str(raw_reason, max_len=256),
        "trigger_pattern": _safe_telemetry_str(raw.get("trigger_pattern"), max_len=256),
        "status": _safe_telemetry_str(raw.get("status"), max_len=32).lower(),
        "occurrences": _safe_nonneg_int(raw.get("occurrences")),
    }
    if isinstance(raw.get("promotion_candidate"), bool):
        rec["promotion_candidate"] = raw["promotion_candidate"]
    for ts_key in ("first_seen_at", "last_seen_at"):
        if (clean_ts := _safe_iso_str(raw.get(ts_key))) is not None:
            rec[ts_key] = clean_ts
    return rec


def _sanitize_friction_entry(raw: Mapping[str, Any]) -> Dict[str, str]:
    return {
        "ts": _safe_iso_str(raw.get("ts")) or "",
        "task_id": _safe_telemetry_str(raw.get("task_id"), max_len=64),
        "agent": _safe_telemetry_str(raw.get("agent"), max_len=64),
        "stage": _safe_telemetry_str(raw.get("stage"), max_len=32),
        "note": _safe_telemetry_str(raw.get("note"), max_len=500),
    }


def _load_friction_jsonl_safe(rig_dir: Path, *, limit: Optional[int] = None) -> List[Dict[str, str]]:
    text = _read_regular_nonlink_text(rig_dir / "friction.jsonl", rig_dir, errors="replace")
    if text is None:
        return []
    entries: List[Dict[str, str]] = []
    for ln in text.splitlines():
        if not ln.strip().startswith("{"):
            continue
        try:
            raw = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if isinstance(raw, Mapping):
            entries.append(_sanitize_friction_entry(raw))
    return entries[-limit:] if (limit is not None and limit > 0) else entries


def render_friction_report(
    entries: Sequence[Dict[str, Any]],
    as_json: bool = False,
) -> str:
    """Render sanitized active post-ship friction entries grouped by task and frequency."""
    by_task: Dict[str, int] = {}
    note_counts: Dict[str, int] = {}
    normalized_entries: List[Dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        item = _sanitize_friction_entry(entry)
        normalized_entries.append(item)
        tid = item["task_id"] or "-"
        by_task[tid] = by_task.get(tid, 0) + 1
        note_text = item["note"]
        if note_text:
            note_counts[note_text] = note_counts.get(note_text, 0) + 1

    by_note = [
        {"note": note, "count": count}
        for note, count in sorted(note_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    if as_json:
        return json.dumps(
            {
                "total_entries": len(normalized_entries),
                "by_task": dict(sorted(by_task.items())),
                "by_note": by_note,
                "entries": normalized_entries,
            },
            indent=2,
        )

    if not normalized_entries:
        return "# StigmeRig Agent Friction Log\n\n_No active friction entries recorded._\n"

    lines = [
        "# StigmeRig Agent Friction Log",
        "",
        f"Total active entries: **{len(normalized_entries)}**",
        "",
        "| Timestamp | Task | Agent | Stage | Note |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for item in normalized_entries:
        lines.append(
            f"| `{_escape_md_cell(str(item.get('ts') or '-'))}` | "
            f"`{_escape_md_cell(str(item.get('task_id') or '-'))}` | "
            f"{_escape_md_cell(str(item.get('agent') or '-'))} | "
            f"`{_escape_md_cell(str(item.get('stage') or '-'))}` | "
            f"{_escape_md_cell(str(item.get('note') or ''))} |"
        )
    return "\n".join(lines) + "\n"


def _safe_nonneg_int(val: Any) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        return 0
    return val


_RBAC_SECRET_RE = re.compile(
    r"(?:sk-[A-Za-z0-9]{20,}|sk_(?:live|test)_[A-Za-z0-9_]{12,}|gh[pousr]_[A-Za-z0-9_]{20,}|"
    r"AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9_.-]{20,}|"
    r"BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY)"
)
_MAX_RBAC_TABLE_KEYS = 64


def _safe_rbac_key(raw: Any) -> str:
    s = "".join(ch for ch in str(raw) if ch.isprintable() and ord(ch) >= 32 and ord(ch) != 127)
    if not s or _RBAC_SECRET_RE.search(s):
        return "<redacted>"
    return s[:64]


def _bucket_rbac_out_key(out: Mapping[str, Any], key: str, max_keys: int) -> str:
    return key if (key in out or len(out) < max_keys) else "<other>"


def _sanitize_rbac_counter_table(raw_table: Any, max_keys: int = _MAX_RBAC_TABLE_KEYS) -> Dict[str, Dict[str, int]]:
    if not isinstance(raw_table, Mapping):
        return {}
    out: Dict[str, Dict[str, int]] = {}
    for k, v in raw_table.items():
        if not isinstance(v, Mapping):
            continue
        target = _bucket_rbac_out_key(out, _safe_rbac_key(k), max_keys)
        row = out.setdefault(target, {"allow": 0, "deny": 0})
        row["allow"] += _safe_nonneg_int(v.get("allow"))
        row["deny"] += _safe_nonneg_int(v.get("deny"))
    return out


def _sanitize_rbac_reason_table(raw_table: Any, max_keys: int = _MAX_RBAC_TABLE_KEYS) -> Dict[str, int]:
    if not isinstance(raw_table, Mapping):
        return {}
    out: Dict[str, int] = {}
    for k, v in raw_table.items():
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            continue
        target = _bucket_rbac_out_key(out, _safe_rbac_key(k), max_keys)
        out[target] = out.get(target, 0) + v
    return out


def _sanitize_rbac_updated_at(raw_ts: Any) -> Optional[str]:
    if not isinstance(raw_ts, str):
        return None
    clean = raw_ts.strip()
    if not clean or len(clean) > 64 or not clean.isprintable():
        return None
    return clean if _try_parse_iso(clean) is not None else None


def _read_rbac_enabled_flag(rig_dir: Path) -> bool:
    from stigmerig.db import _is_link_or_junction

    cfg_path = rig_dir / "rig.json"
    if not cfg_path.is_file() or _is_link_or_junction(cfg_path):
        return False
    try:
        from stigmerig.safe_io import read_regular_nonlink_json

        raw_cfg = read_regular_nonlink_json(cfg_path)
        mcp_cfg = raw_cfg.get("mcp") if isinstance(raw_cfg, dict) else None
        return isinstance(mcp_cfg, dict) and mcp_cfg.get("audit_rbac") is True
    except (OSError, ValueError):
        return False


def _read_mcp_rbac_stats_dir(rig_dir: Path) -> Dict[str, Any]:
    from stigmerig.db import _is_link_or_junction

    empty: Dict[str, Any] = {"enabled": False, "allow": 0, "deny": 0, "by_tool": {}, "by_role": {}, "by_reason": {}}
    if _is_link_or_junction(rig_dir):
        return empty
    empty["enabled"] = _read_rbac_enabled_flag(rig_dir)
    stats_path = rig_dir / "mcp_rbac_stats.json"
    if not stats_path.is_file() or _is_link_or_junction(stats_path):
        return empty
    try:
        from stigmerig.safe_io import read_regular_nonlink_json

        if stats_path.stat().st_size > 262144:
            return empty
        raw = read_regular_nonlink_json(stats_path, max_bytes=262144)
    except (OSError, ValueError):
        return empty
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        return empty
    return {
        "enabled": empty["enabled"],
        "allow": _safe_nonneg_int(raw.get("allow")),
        "deny": _safe_nonneg_int(raw.get("deny")),
        "by_tool": _sanitize_rbac_counter_table(raw.get("by_tool")),
        "by_role": _sanitize_rbac_counter_table(raw.get("by_role")),
        "by_reason": _sanitize_rbac_reason_table(raw.get("by_reason")),
        "updated_at": _sanitize_rbac_updated_at(raw.get("updated_at")),
    }


def _top_deny_entries(table: Mapping[str, Any], top_n: int) -> List[Dict[str, Any]]:
    rows: List[tuple[int, str]] = []
    for k, v in table.items():
        if isinstance(v, dict):
            d = _safe_nonneg_int(v.get("deny"))
            if d > 0:
                rows.append((d, _safe_rbac_key(k)))
    rows.sort(key=lambda pair: (-pair[0], pair[1]))
    return [{"name": name, "deny": cnt} for cnt, name in rows[: max(0, top_n)]]


def summarize_mcp_rbac_dir(rig_dir: Path, top_n: int = 5, *, strict: bool = False) -> Dict[str, Any]:
    """Summarize aggregate MCP RBAC stats safely without requiring queue.db or audit.db."""
    stats = _read_mcp_rbac_stats_dir(Path(rig_dir))
    allow = _safe_nonneg_int(stats.get("allow"))
    deny = _safe_nonneg_int(stats.get("deny"))
    total = allow + deny
    reasons: List[tuple[int, str]] = []
    for k, v in (stats.get("by_reason") or {}).items():
        if str(k) == "allowed":
            continue
        cnt = _safe_nonneg_int(v)
        if cnt > 0:
            reasons.append((cnt, _safe_rbac_key(k)))
    reasons.sort(key=lambda pair: (-pair[0], pair[1]))
    summary: Dict[str, Any] = {
        "enabled": bool(stats.get("enabled", False)),
        "allow": allow,
        "deny": deny,
        "total": total,
        "deny_rate": round(deny / total, 4) if total > 0 else 0.0,
        "top_denied_tools": _top_deny_entries(stats.get("by_tool") or {}, top_n),
        "top_denied_roles": _top_deny_entries(stats.get("by_role") or {}, top_n),
        "top_deny_reasons": [{"reason": r, "count": c} for c, r in reasons[: max(0, top_n)]],
        "updated_at": stats.get("updated_at"),
    }
    if strict:
        summary["strict"] = True
    return summary


def format_mcp_rbac_text(summary: Mapping[str, Any]) -> str:
    """Render concise plain-text MCP RBAC telemetry summary."""
    state = "enabled" if summary.get("enabled") else "disabled"
    rate_pct = float(summary.get("deny_rate") or 0.0) * 100.0
    lines = [f"MCP RBAC Telemetry ({state}): allow={summary.get('allow', 0)} deny={summary.get('deny', 0)} total={summary.get('total', 0)} deny_rate={rate_pct:.1f}%"]
    for item in summary.get("top_denied_tools") or ():
        lines.append(f"  tool {item['name']}: {item['deny']} deny")
    for item in summary.get("top_denied_roles") or ():
        lines.append(f"  role {item['name']}: {item['deny']} deny")
    for item in summary.get("top_deny_reasons") or ():
        lines.append(f"  reason {item['reason']}: {item['count']}")
    return "\n".join(lines)
