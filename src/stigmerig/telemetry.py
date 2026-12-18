"""StigmeRig telemetry exporter for Mermaid sequence diagrams and metrics."""

from __future__ import annotations

import datetime
import inspect
import json
import math
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from stigmerig.db import BAND_METRICS, DEFAULT_FRONTIER_MODEL_TOKENS, StigmeRigDB, _escape_md_cell, _is_self_approval, _validate_diff_metrics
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


def evaluate_western_electric_bands(
    samples: Sequence[float | int],
    window: int = 20,
    min_samples: int = 8,
    direction: str = "upper",
    rules: str = "western_electric",
) -> Dict[str, Any]:
    """Evaluate statistical control bands and Western Electric run rules on a numeric series."""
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
        if isinstance(x, bool) or not isinstance(x, (int, float)):
            raise ValueError("samples must contain only finite int or float values")
        fx = float(x)
        if not math.isfinite(fx):
            raise ValueError("samples must contain only finite int or float values")
        floats.append(fx)

    recent = floats[-window:]
    if len(recent) < min_samples:
        return {
            "status": "insufficient_data",
            "sample_count": len(recent),
            "min_samples": min_samples,
            "mean": None,
            "stdev": None,
            "latest": round(recent[-1], 4) if recent else None,
            "z_score": None,
            "tier": "insufficient_data",
            "action": "none",
            "triggered_rules": [],
        }

    baseline = recent[:-1]
    latest = recent[-1]
    mean = sum(baseline) / len(baseline)
    stdev = math.sqrt(sum((v - mean) ** 2 for v in baseline) / len(baseline))

    if stdev == 0.0:
        breach = (latest > mean) if direction == "upper" else (latest != mean)
        tier = "3sigma" if breach else "normal"
        z_score: Optional[float] = None if breach else 0.0
        triggered_rules = ["rule_1_3sigma_zero_variance"] if breach else []
    else:
        zs = [(v - mean) / stdev for v in recent]
        z_latest = zs[-1]
        both = direction == "both"
        max_rank = 0
        triggered_rules = []

        if (abs(z_latest) > 3.0) if both else (z_latest > 3.0):
            triggered_rules.append("rule_1_3sigma")
            max_rank = max(max_rank, 3)
        if (abs(z_latest) > 2.0) if both else (z_latest > 2.0):
            triggered_rules.append("rule_1_2sigma")
            max_rank = max(max_rank, 2)
        if rules == "western_electric":
            if len(zs) >= 3:
                tail3 = zs[-3:]
                if sum(1 for z in tail3 if z > 2.0) >= 2 or (both and sum(1 for z in tail3 if z < -2.0) >= 2):
                    triggered_rules.append("rule_2_2of3_2sigma")
                    max_rank = max(max_rank, 2)
            if len(zs) >= 5:
                tail5 = zs[-5:]
                if sum(1 for z in tail5 if z > 1.0) >= 4 or (both and sum(1 for z in tail5 if z < -1.0) >= 4):
                    triggered_rules.append("rule_3_4of5_1sigma")
                    max_rank = max(max_rank, 2)
            if len(zs) >= 8:
                tail8 = zs[-8:]
                if all(z > 0.0 for z in tail8) or (both and all(z < 0.0 for z in tail8)):
                    triggered_rules.append("rule_4_8side_drift")
                    max_rank = max(max_rank, 1)
        if (abs(z_latest) > 1.0) if both else (z_latest > 1.0):
            triggered_rules.append("rule_0_1sigma")
            max_rank = max(max_rank, 1)

        tier = _BAND_TIER_NAMES[max_rank]
        z_score = round(z_latest, 4)

    return {
        "status": "ok",
        "sample_count": len(recent),
        "min_samples": min_samples,
        "mean": round(mean, 4),
        "stdev": round(stdev, 4),
        "latest": round(latest, 4),
        "z_score": z_score,
        "tier": tier,
        "action": BAND_ACTION_MAP[tier],
        "triggered_rules": triggered_rules,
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


def _sanitize_mermaid_text(value: Any) -> str:
    return str(value).replace("\r\n", " ").replace("\r", " ").replace("\n", " ").replace('"', "'").strip()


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

    def get_events(self, task_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Fetch chronological task events from queue.db supporting both Tier A and Tier B schemas."""
        if task_id is not None:
            task_id = str(task_id).strip()
            if not task_id:
                return []
        if not self.db.queue_db_path.is_file():
            return []
        params: List[Any] = []
        where_clause = ""
        if task_id is not None:
            where_clause = " WHERE TRIM(task_id, ' \t\n\r\f\v') = ?"
            params.append(task_id)

        with self.db.get_queue_conn() as conn:
            cur = conn.cursor()
            cur.execute("PRAGMA table_info(task_events)")
            cols = {r["name"] for r in cur.fetchall()}
            if not cols or "task_id" not in cols:
                return []
            order_col = "COALESCE(id, event_id)" if {"id", "event_id"} <= cols else ("id" if "id" in cols else ("event_id" if "event_id" in cols else "rowid"))
            query = f"SELECT * FROM task_events{where_clause} ORDER BY {order_col} ASC"
            cur.execute(query, params)
            raw_rows = [dict(r) for r in cur.fetchall()]

        norm_rows: List[Dict[str, Any]] = []
        for r in raw_rows:
            clean_tid = str(r["task_id"]).strip() if r.get("task_id") is not None else ""
            if not clean_tid:
                continue
            norm = {**r, "task_id": clean_tid}
            if norm.get("id") is None and "event_id" in norm:
                norm["id"] = norm["event_id"]
            for b_col, a_col in (("agent", "actor"), ("payload", "message"), ("timestamp", "created_at")):
                b_val, a_val = norm.get(b_col), norm.get(a_col)
                if (b_val is None or (isinstance(b_val, str) and not b_val.strip())) and ((a_val is not None and str(a_val).strip()) or (b_col not in norm and a_col in norm)):
                    norm[b_col] = a_val
            norm.setdefault("timestamp", "")
            raw_event_type = str(norm.get("event_type") or "").strip()
            norm["raw_event_type"] = raw_event_type
            upper_type = raw_event_type.upper()
            if upper_type in _EVENT_TYPE_MAP:
                norm["event_type"] = _EVENT_TYPE_MAP[upper_type]
            else:
                norm["event_type"] = raw_event_type
            norm_rows.append(norm)
        return norm_rows

    def generate_mermaid_sequence(self, task_id: Optional[str] = None) -> str:
        """Render a Mermaid sequence diagram visualizing agent handoffs."""
        events = self.get_events(task_id)
        if not events:
            return "sequenceDiagram\n    Note over System: No events recorded\n"

        lines = ["sequenceDiagram", "    autonumber"]

        # Discover participants
        participants: List[str] = ["System"]
        for ev in events:
            agent = str(ev.get("agent") or "").strip() or "System"
            if agent not in participants:
                participants.append(agent)
            raw_verifier = _parse_payload_dict(ev.get("payload")).get("verifier")
            verifier = raw_verifier.strip() if isinstance(raw_verifier, str) else ""
            if verifier and verifier not in participants:
                participants.append(verifier)

        actor_map: Dict[str, str] = {}
        used_ids: set[str] = set()

        for p in participants:
            if re.fullmatch(r"[A-Za-z0-9_]+", p):
                safe_id = p
                if safe_id in used_ids:
                    counter = 1
                    while f"{safe_id}_{counter}" in used_ids:
                        counter += 1
                    safe_id = f"{safe_id}_{counter}"
                actor_map[p] = safe_id
                used_ids.add(safe_id)
                lines.append(f"    actor {safe_id}")
            else:
                base = re.sub(r"[^A-Za-z0-9_]", "_", p).strip("_") or "actor"
                safe_id = base
                counter = 1
                while safe_id in used_ids:
                    safe_id = f"{base}_{counter}"
                    counter += 1
                used_ids.add(safe_id)
                actor_map[p] = safe_id
                lines.append(f'    actor {safe_id} as "{_sanitize_mermaid_text(p)}"')

        for ev in events:
            t_id = ev["task_id"]
            e_type = ev["event_type"]
            agent = str(ev.get("agent") or "").strip() or "System"
            agent_id = actor_map.get(agent, agent)
            sys_id = actor_map.get("System", "System")
            payload = _parse_payload_dict(ev.get("payload"))

            if e_type == "created":
                lines.append(f"    {sys_id}->>{agent_id}: Create {t_id}")
            elif e_type == "claimed":
                lines.append(f"    {agent_id}->>{sys_id}: Claim lease for {t_id}")
            elif e_type == "completed":
                raw_verifier = payload.get("verifier")
                verifier = raw_verifier.strip() if isinstance(raw_verifier, str) else ""
                if verifier and verifier != agent:
                    verifier_id = actor_map.get(verifier, verifier)
                    lines.append(f"    {agent_id}->>{verifier_id}: Submit {t_id} for review")
                    lines.append(f"    {verifier_id}->>{sys_id}: Verified {t_id}")
                else:
                    lines.append(f"    {agent_id}->>{sys_id}: Completed {t_id}")
            elif e_type == "blocked":
                raw_reason = payload.get("reason")
                reason = (_sanitize_mermaid_text(raw_reason) if raw_reason is not None else "") or "unknown"
                lines.append(f"    {agent_id}->>{sys_id}: Report blocked {t_id} ({reason})")
            else:
                lines.append(f"    {agent_id}->>{sys_id}: {e_type} {t_id}")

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
        """Load trap registry entries and recurring blocker candidates."""
        traps_list: List[Dict[str, Any]] = []
        traps_path = self.db._resolve_blocker_traps_path() if hasattr(self.db, "_resolve_blocker_traps_path") else (self.db.rig_dir / "traps.json")
        if traps_path.exists():
            try:
                traps_doc = json.loads(traps_path.read_text(encoding="utf-8"))
                if isinstance(traps_doc, dict) and isinstance(traps_doc.get("traps"), list):
                    traps_list = [x for x in traps_doc["traps"] if isinstance(x, dict)]
            except (OSError, json.JSONDecodeError, TypeError, ValueError):
                traps_list = []
        recurring = [t for t in traps_list if int(t.get("occurrences") or 0) >= 3 and str(t.get("status") or "").strip().lower() != "dismissed"]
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

    def compute_topology_and_dmv_metrics(self, events: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """Compute wave topology shapes, verifier overhead ratios, and blocker trap summaries."""
        tasks_by_id: Dict[str, Dict[str, Any]] = {}
        if self.db.queue_db_path.is_file():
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
        all_tasks: List[Dict[str, Any]] = list(tasks_by_id.values())

        events = self.get_events() if events is None else events
        completed_event_ids: set[str] = set()
        completed_ts_by_task: Dict[str, datetime.datetime] = {}
        created_ts_by_task: Dict[str, datetime.datetime] = {}
        claimed_ts_by_task: Dict[str, List[datetime.datetime]] = {}
        review_ts_by_task: Dict[str, datetime.datetime] = {}
        for ev in events:
            t_id = str(ev.get("task_id") or "").strip()
            if t_id and ev.get("event_type") == "completed":
                completed_event_ids.add(t_id)
            ts = _try_parse_iso(ev.get("timestamp"))
            if not t_id or ts is None:
                continue
            if ev.get("event_type") == "created" and t_id not in created_ts_by_task:
                created_ts_by_task[t_id] = ts
            elif ev.get("event_type") == "claimed":
                claimed_ts_by_task.setdefault(t_id, []).append(ts)
            elif ev.get("event_type") == "review":
                review_ts_by_task[t_id] = ts
            elif ev.get("event_type") == "completed":
                completed_ts_by_task[t_id] = ts
        completed_duration_ids = {tid for tid in completed_ts_by_task if tid in created_ts_by_task or tid in claimed_ts_by_task}

        referenced_parents = {
            str(t["parent_id"]).strip()
            for t in all_tasks
            if t.get("parent_id") and str(t["parent_id"]).strip() and str(t["parent_id"]).strip() != str(t.get("id") or "").strip()
        }

        def is_epic_record(row: Dict[str, Any]) -> bool:
            rec_type = str(row.get("type") or "").strip().lower()
            if rec_type in ("epic", "stigmerig_coordinator") or str(row.get("archetype") or "").strip().lower() in ("epic", "stigmerig_coordinator"):
                return True
            return str(row.get("id") or "").strip() in referenced_parents

        leaf_tasks = [t for t in all_tasks if not is_epic_record(t)]
        total_records = len(all_tasks)
        total_tasks = len(leaf_tasks)

        completed_tasks = sum(
            1
            for t in leaf_tasks
            if " ".join(str(t.get("status") or "").split()).lower() in _COMPLETED_TASK_STATUSES
            or t["id"] in completed_duration_ids
            or t["id"] in completed_event_ids
        )

        verify_only_arch = {a.strip().lower() for a in VERIFY_ONLY_ARCHETYPES}
        verify_only_count = sum(
            1
            for t in leaf_tasks
            if str(t.get("archetype") or "").strip().lower() in verify_only_arch
        )
        verify_only_ratio = round(verify_only_count / total_tasks, 4) if total_tasks > 0 else 0.0
        dmv_alert = verify_only_ratio > 0.30

        self_execution_overrides = sum(
            1 for ev in events if ev.get("event_type") == "self_execution_override"
        )
        ceremony_ratio = (
            round((verify_only_count + self_execution_overrides) / total_tasks, 4)
            if total_tasks > 0
            else 0.0
        )

        frontier_tokens = self.db._load_rig_config().get("frontier_model_tokens") or DEFAULT_FRONTIER_MODEL_TOKENS
        task_arch_map = {t["id"]: str(t.get("archetype") or "").strip().lower() for t in leaf_tasks}
        leaf_ids = {t["id"] for t in leaf_tasks}
        claimants_by_task: Dict[str, set[str]] = {}
        blocked_leaf_ids: set[str] = set()
        force_claimed_leaf_ids: set[str] = set()
        verified_completed_ids: set[str] = set()
        over_ids: set[str] = set()
        for ev in events:
            tid = str(ev.get("task_id") or "").strip()
            if not tid or tid not in leaf_ids:
                continue
            ev_type = ev.get("event_type")
            if ev_type in ("claimed", "review", "review_submitted", "completed"):
                payload_d = _parse_payload_dict(ev.get("payload"))
                raw_m = payload_d.get("model_id") or ev.get("model_id")
                if raw_m and str(raw_m).strip():
                    seat_val = str(payload_d.get("seat") or ev.get("seat") or "").strip().lower()
                    eff_arch = seat_val if seat_val in verify_only_arch else task_arch_map.get(tid, seat_val)
                    if eff_arch in verify_only_arch and any(str(tok).lower() in str(raw_m).lower() for tok in frontier_tokens):
                        over_ids.add(tid)
            if ev_type == "claimed":
                if _is_system_bookkeeping_event(ev):
                    continue
                actor = str(ev.get("agent") or "").strip().lower()
                if actor:
                    claimants_by_task.setdefault(tid, set()).add(actor)
                if _has_force_claimed_marker(ev.get("payload")) or _has_force_claimed_marker(ev.get("message")):
                    force_claimed_leaf_ids.add(tid)
            elif ev_type == "blocked":
                if not _is_system_bookkeeping_event(ev):
                    blocked_leaf_ids.add(tid)
            elif ev_type == "completed" and self._is_verified_completion(ev):
                verified_completed_ids.add(tid)
        diff_metrics_by_task = self._collect_diff_metrics_by_task(events, leaf_ids=leaf_ids)

        pending_review_tasks = sum(
            1 for t in leaf_tasks if str(t.get("status") or "").strip().lower() == "review"
        )
        review_wait_pairs = self._collect_review_wait_pairs(
            review_ts_by_task, completed_ts_by_task, created_ts_by_task
        )
        review_wait_ratio = (
            round(sum(r for r, _ in review_wait_pairs) / sum(t for _, t in review_wait_pairs), 4)
            if review_wait_pairs
            else 0.0
        )
        max_pending_cfg = self.db._load_rig_config().get("max_pending_review")
        review_cap = max_pending_cfg if max_pending_cfg is not None else 3
        review_bottleneck_alert = bool(pending_review_tasks >= review_cap or review_wait_ratio > 0.40)

        completed_leaf_ids = {
            t["id"]
            for t in leaf_tasks
            if " ".join(str(t.get("status") or "").split()).lower() in _COMPLETED_TASK_STATUSES
            or t["id"] in completed_duration_ids
            or t["id"] in completed_event_ids
        }
        unverified_completed_count = len(completed_leaf_ids - verified_completed_ids)
        unverified_completion_rate = (
            round(unverified_completed_count / completed_tasks, 4) if completed_tasks > 0 else 0.0
        )

        rework_task_ids = (
            {tid for tid, actors in claimants_by_task.items() if len(actors) >= 2}
            | blocked_leaf_ids
            | force_claimed_leaf_ids
        )
        rework_tasks = len(rework_task_ids)
        rework_rate = round(rework_tasks / total_tasks, 4) if total_tasks > 0 else 0.0

        grouped_by_epic: Dict[str, List[Dict[str, Any]]] = {}
        for t in leaf_tasks:
            parent_id = str(t.get("parent_id") or "").strip()
            if not parent_id or parent_id == str(t.get("id") or "").strip():
                continue
            grouped_by_epic.setdefault(parent_id, []).append(t)

        epics_summary: Dict[str, Dict[str, Any]] = {}
        for parent_id, children in sorted(grouped_by_epic.items()):
            intervals = _build_epic_wave_intervals(
                children, created_ts_by_task, claimed_ts_by_task, completed_ts_by_task
            )

            wave_sizes: List[int] = []
            current_wave_min_start: Optional[datetime.datetime] = None
            current_wave_max_end: Optional[datetime.datetime] = None
            current_wave_count = 0

            for start_dt, end_dt, _ in intervals:
                if current_wave_max_end is None or current_wave_min_start is None:
                    current_wave_min_start = start_dt
                    current_wave_max_end = end_dt
                    current_wave_count = 1
                elif start_dt >= current_wave_max_end and start_dt > current_wave_min_start:
                    wave_sizes.append(current_wave_count)
                    current_wave_min_start = start_dt
                    current_wave_max_end = end_dt
                    current_wave_count = 1
                else:
                    current_wave_count += 1
                    if end_dt > current_wave_max_end:
                        current_wave_max_end = end_dt

            if current_wave_count > 0:
                wave_sizes.append(current_wave_count)

            n_children = len(children)
            phase_depth = len(wave_sizes)
            max_wave_width = max(wave_sizes) if wave_sizes else 0

            if n_children <= 1:
                topology_class = "single"
            elif phase_depth == 1:
                topology_class = "concurrent"
            elif max_wave_width == 1:
                topology_class = "linear"
            else:
                topology_class = "hybrid_dag"

            epics_summary[parent_id] = {
                "total_tasks": n_children,
                "phase_depth": phase_depth,
                "max_wave_width": max_wave_width,
                "topology_class": topology_class,
            }

        reason_counts = _collect_blocked_reasons(events)

        traps_list, recurring_candidates = self._load_traps_summary()
        health_waiver_count = self._count_health_waivers(events)

        lines_added_total = sum(m["lines_added"] for m in diff_metrics_by_task.values())
        lines_deleted_total = sum(m["lines_deleted"] for m in diff_metrics_by_task.values())
        net_loc_delta_total = sum(m["net_loc_delta"] for m in diff_metrics_by_task.values())
        files_deleted_total = sum(m["files_deleted"] for m in diff_metrics_by_task.values())
        subtractive_task_count = sum(1 for m in diff_metrics_by_task.values() if m["net_loc_delta"] < 0)

        max_diff_lines = self.db._load_rig_config().get("max_diff_lines", 400)
        task_diffs = {tid: m["lines_added"] + m["lines_deleted"] for tid, m in diff_metrics_by_task.items()}
        max_task_diff_lines = max(task_diffs.values(), default=0)
        oversized_diff_tasks = sorted(tid for tid, dl in task_diffs.items() if dl > max_diff_lines)
        ratios = self._compute_ceremony_and_token_ratios(events, verify_only_count, completed_tasks, lines_added_total, lines_deleted_total)

        return {
            "total_tasks": total_tasks,
            "total_records": total_records,
            "completed_tasks": completed_tasks,
            "verify_only_tasks": verify_only_count,
            "verify_only_ratio": verify_only_ratio,
            "dmv_alert": dmv_alert,
            "self_execution_overrides": self_execution_overrides,
            "ceremony_ratio": ceremony_ratio,
            **ratios,
            "rework_tasks": rework_tasks,
            "rework_rate": rework_rate,
            "waiting_human_tasks": _count_waiting_human_tasks(leaf_tasks),
            "pushback_override_rate": _query_pushback_override_rate(self.db),
            "pending_review_tasks": pending_review_tasks,
            "review_wait_ratio": review_wait_ratio,
            "review_bottleneck_alert": review_bottleneck_alert,
            "unverified_completion_rate": unverified_completion_rate,
            "tier_overprovisioned_count": len(over_ids),
            "tier_overprovisioned_tasks": sorted(over_ids),
            "tier_overprovisioned_alert": bool(over_ids),
            "lines_added_total": lines_added_total,
            "lines_deleted_total": lines_deleted_total,
            "net_loc_delta_total": net_loc_delta_total,
            "files_deleted_total": files_deleted_total,
            "subtractive_task_count": subtractive_task_count,
            "max_task_diff_lines": max_task_diff_lines,
            "oversized_diff_tasks": oversized_diff_tasks,
            "oversized_diff_count": len(oversized_diff_tasks),
            "health_waiver_count": health_waiver_count,
            "epics": epics_summary,
            "blocked_reasons": {"by_reason": reason_counts, "total_blocked_events": sum(reason_counts.values()), "total_traps": len(traps_list), "recurring_candidates": recurring_candidates},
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
            ev_type_low = str(ev.get("event_type") or "").strip().lower()
            if ev_type_low not in ("completed", "diff_metrics"):
                continue
            payload_d = _parse_payload_dict(ev.get("payload"))
            raw_dm = payload_d.get("diff_metrics")
            if raw_dm is None and ev_type_low == "diff_metrics" and payload_d:
                raw_dm = payload_d
            if isinstance(raw_dm, dict):
                try:
                    norm_dm = _validate_diff_metrics(raw_dm)
                except ValueError:
                    norm_dm = None
                if norm_dm is not None:
                    out.pop(tid, None)
                    out[tid] = norm_dm
        return out

    def evaluate_control_bands(
        self,
        events: Optional[List[Dict[str, Any]]] = None,
        durations: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Evaluate Western Electric control bands across task duration and diff metrics."""
        shared_events = self.get_events() if events is None else events
        shared_durations = self.compute_duration_metrics(shared_events) if durations is None else durations

        exec_series: List[float | int] = []
        review_series: List[float | int] = []
        for item in shared_durations:
            ev_val = item.get("exec_seconds")
            if ev_val is not None and not isinstance(ev_val, bool):
                exec_series.append(ev_val)
            rv_val = item.get("review_seconds")
            if rv_val is not None and not isinstance(rv_val, bool):
                review_series.append(rv_val)

        diff_by_task = self._collect_diff_metrics_by_task(shared_events, leaf_ids=None)
        diff_lines_series: List[int] = [
            m["lines_added"] + m["lines_deleted"] for m in diff_by_task.values()
        ]
        net_loc_series: List[int] = [m["net_loc_delta"] for m in diff_by_task.values()]

        series_by_metric: Dict[str, Sequence[float | int]] = {
            "exec_seconds": exec_series,
            "review_seconds": review_series,
            "diff_lines": diff_lines_series,
            "net_loc_delta": net_loc_series,
        }

        cb_cfg = self.db._load_rig_config().get("control_bands") or {}
        tier_rank = {
            "insufficient_data": 0,
            "normal": 1,
            "1sigma": 2,
            "2sigma": 3,
            "3sigma": 4,
        }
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

    def export_metrics_json(self) -> Dict[str, Any]:
        """Export structured duration, governance, topology, and blocker metrics."""
        events = self.get_events()
        durations = self.compute_duration_metrics(events)
        return {
            "durations": durations,
            "governance_and_topology": self.compute_topology_and_dmv_metrics(events),
            "control_bands": self.evaluate_control_bands(events=events, durations=durations),
        }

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


def render_friction_report(
    entries: Sequence[Dict[str, Any]],
    as_json: bool = False,
) -> str:
    """Render active post-ship friction entries grouped by task and frequency as JSON or Markdown."""
    by_task: Dict[str, int] = {}
    note_counts: Dict[str, int] = {}
    normalized_entries: List[Dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        item = dict(entry)
        normalized_entries.append(item)
        tid = str(item.get("task_id") or "-")
        by_task[tid] = by_task.get(tid, 0) + 1
        note_text = str(item.get("note") or "")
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
