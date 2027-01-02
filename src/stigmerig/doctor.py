"""Read-only, <300 ms 4-chunk Cowan health triage CLI engine for StigmeRig."""

from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
import sqlite3
import stat
import time
from typing import Any, Dict, List, Optional


COUPLED_AUDIT_ACTIONS: frozenset[str] = frozenset({
    "task_created",
    "task_claimed",
    "task_review_submitted",
    "task_completed",
    "task_blocked",
    "status_todo",
    "status_blocked",
    "status_cancelled",
    "status_archived",
    "complete",
})
COUPLED_QUEUE_EVENTS: frozenset[str] = frozenset({
    "created",
    "claimed",
    "review_submitted",
    "completed",
    "blocked",
    "status_todo",
    "status_blocked",
    "status_cancelled",
    "status_archived",
})
_PRE_DONE_AUDIT_ACTIONS: frozenset[str] = frozenset({
    "task_created",
    "task_claimed",
    "task_review_submitted",
})


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _resolve_repo_root_if_git(rig_dir: Path) -> Optional[Path]:
    """Return enclosing git repository root for rig_dir.parent, or None if not in a git repo."""
    from stigmerig.db_helpers import _is_reparse_link

    if _is_reparse_link(rig_dir):
        return None
    try:
        start = rig_dir.parent.resolve()
    except OSError:
        return None
    for cand in (start, *start.parents):
        dot_git = cand / ".git"
        if dot_git.exists() and not _is_reparse_link(dot_git):
            return cand
    return None


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (name,),
    ).fetchone()
    return row is not None


def _scan_queue_tasks(conn: sqlite3.Connection) -> Dict[str, Any]:
    task_ids: set[str] = set()
    active_task_ids: List[str] = []
    done_tasks: List[tuple[str, str]] = []
    done_task_ids: set[str] = set()
    pending_review = 0
    for tid, status, updated_at in conn.execute("SELECT id, status, updated_at FROM tasks").fetchall():
        tid_s = str(tid)
        task_ids.add(tid_s)
        if status is not None:
            status_s = str(status)
            if status_s not in ("done", "cancelled", "canceled", "archived"):
                active_task_ids.append(tid_s)
            if status_s == "review":
                pending_review += 1
        if str(status or "").strip().lower() == "done":
            done_tasks.append((tid_s, str(updated_at or "")))
            done_task_ids.add(tid_s)
    return {
        "task_ids": task_ids,
        "active_task_ids": active_task_ids,
        "pending_review": pending_review,
        "done_tasks": done_tasks,
        "done_task_ids": done_task_ids,
    }


def _read_task_events(conn: sqlite3.Connection) -> Optional[List[tuple[str, str, str]]]:
    if not _table_exists(conn, "task_events"):
        return None
    return [
        (str(tid), str(ev_type or ""), str(ts or ""))
        for tid, ev_type, ts in conn.execute("SELECT task_id, event_type, timestamp FROM task_events").fetchall()
    ]


def _extract_queue_tx_rows(conn: sqlite3.Connection) -> Optional[Dict[str, Any]]:
    if not (_table_exists(conn, "tasks") and _table_exists(conn, "task_events")):
        return None
    data = _scan_queue_tasks(conn)
    data["tx_rows"] = _read_task_events(conn)
    return data


def _read_queue_tx_rows(rig_dir: Path) -> Optional[Dict[str, Any]]:
    """Read tasks and task_events rows strictly read-only for coupled tx checks."""
    from stigmerig.db_helpers import _is_reparse_link, open_sqlite_readonly

    qpath = rig_dir / "queue.db"
    if _is_reparse_link(rig_dir) or _is_reparse_link(qpath) or not qpath.is_file():
        return None
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = open_sqlite_readonly(qpath, rig_dir, timeout=2.0)
        return _extract_queue_tx_rows(conn)
    except (PermissionError, sqlite3.DatabaseError, OSError, ValueError):
        return None
    finally:
        if conn is not None:
            conn.close()


def _read_audit_tx_rows(rig_dir: Path) -> Optional[List[tuple[str, str, str]]]:
    """Read lightweight audit_log rows strictly read-only for coupled tx checks."""
    from stigmerig.db_helpers import _is_reparse_link, open_sqlite_readonly

    apath = rig_dir / "audit.db"
    if _is_reparse_link(rig_dir) or _is_reparse_link(apath) or not apath.is_file():
        return None
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = open_sqlite_readonly(apath, rig_dir, timeout=2.0)
        if not _table_exists(conn, "audit_log"):
            return None
        return [
            (str(tid), str(ts or ""), str(action or ""))
            for tid, ts, action in conn.execute("SELECT task_id, timestamp, action FROM audit_log").fetchall()
        ]
    except (PermissionError, sqlite3.DatabaseError, OSError, ValueError):
        return None
    finally:
        if conn is not None:
            conn.close()


def _torn_finding(direction: str, task_id: str, timestamp: str, action: str) -> Dict[str, Any]:
    return {
        "code": "TORN_COUPLED_TX",
        "kind": direction,
        "direction": direction,
        "authoritative": "audit.db",
        "task_id": task_id,
        "timestamp": timestamp,
        "action": action,
    }


def _index_queue_tx_rows(
    tx_rows: List[tuple[str, str, str]],
) -> tuple[set[tuple[str, str]], List[tuple[str, str, str]]]:
    event_pairs: set[tuple[str, str]] = set()
    coupled_events: List[tuple[str, str, str]] = []
    for tid, ev_type, ts in tx_rows:
        tid_s, ev_s, ts_s = str(tid), str(ev_type or ""), str(ts or "")
        event_pairs.add((tid_s, ts_s))
        if ev_s in COUPLED_QUEUE_EVENTS:
            coupled_events.append((tid_s, ts_s, ev_s))
    return event_pairs, coupled_events


def _audit_row_fields(row: Any) -> tuple[str, str, str]:
    if isinstance(row, dict):
        return str(row.get("task_id")), str(row.get("timestamp") or ""), str(row.get("action") or "")
    return str(row[0]), str(row[1] or ""), str(row[2] or "")


def _index_audit_tx_rows(
    audit_rows: List[Any],
) -> tuple[set[tuple[str, str]], dict[str, set[str]], List[tuple[str, str, str]]]:
    audit_pairs: set[tuple[str, str]] = set()
    actions_by_task: dict[str, set[str]] = {}
    coupled_audits: List[tuple[str, str, str]] = []
    for row in audit_rows:
        tid_s, ts_s, act_s = _audit_row_fields(row)
        audit_pairs.add((tid_s, ts_s))
        actions_by_task.setdefault(tid_s, set()).add(act_s)
        if act_s in COUPLED_AUDIT_ACTIONS:
            coupled_audits.append((tid_s, ts_s, act_s))
    return audit_pairs, actions_by_task, coupled_audits


def _resolve_done_tasks(q_data: Dict[str, Any]) -> List[tuple[str, str]]:
    done_tasks = q_data.get("done_tasks")
    if done_tasks is not None:
        return list(done_tasks)
    return [(str(tid), "") for tid in sorted(q_data.get("done_task_ids") or ())]


def _diff_coupled_tx_indexes(
    q_index: tuple[set[str], List[tuple[str, str]], set[tuple[str, str]], List[tuple[str, str, str]]],
    a_index: tuple[set[tuple[str, str]], dict[str, set[str]], List[tuple[str, str, str]]],
) -> List[Dict[str, Any]]:
    task_ids, done_tasks, event_pairs, coupled_events = q_index
    audit_pairs, actions_by_task, coupled_audits = a_index
    findings: List[Dict[str, Any]] = []
    for tid, ts, act in coupled_audits:
        if (tid, ts) not in event_pairs or tid not in task_ids:
            findings.append(_torn_finding("audit_without_queue", tid, ts, act))
    flagged_done_ids: set[str] = set()
    for tid, ts, ev_type in coupled_events:
        if (tid, ts) not in audit_pairs:
            findings.append(_torn_finding("queue_without_audit", tid, ts, ev_type))
            if ev_type == "completed":
                flagged_done_ids.add(tid)
    for tid, updated_at in done_tasks:
        if tid in flagged_done_ids:
            continue
        if not (actions_by_task.get(tid, set()) - _PRE_DONE_AUDIT_ACTIONS):
            findings.append(_torn_finding("queue_without_audit", tid, updated_at, "task_completed"))
    return findings


def _detect_torn_coupled_tx_from_data(
    q_data: Optional[Dict[str, Any]],
    audit_rows: Optional[List[Any]],
) -> List[Dict[str, Any]]:
    """Detect mismatches between coupled queue.db and audit.db rows without opening DBs."""
    if not q_data or audit_rows is None:
        return []
    tx_rows = q_data.get("tx_rows")
    task_ids = q_data.get("task_ids")
    if tx_rows is None or task_ids is None:
        return []
    event_pairs, coupled_events = _index_queue_tx_rows(tx_rows)
    a_index = _index_audit_tx_rows(audit_rows)
    q_index = (task_ids, _resolve_done_tasks(q_data), event_pairs, coupled_events)
    return _diff_coupled_tx_indexes(q_index, a_index)


def detect_torn_coupled_tx(rig_dir: Path) -> List[Dict[str, Any]]:
    """Detect mismatches between coupled queue.db and audit.db transactions (read-only)."""
    q_data = _read_queue_tx_rows(rig_dir)
    a_rows = _read_audit_tx_rows(rig_dir)
    return _detect_torn_coupled_tx_from_data(q_data, a_rows)


def _count_friction_lines_safe(rig_dir: Path) -> int:
    from stigmerig.db_helpers import _is_reparse_link

    if _is_reparse_link(rig_dir):
        return 0
    fpath = rig_dir / "friction.jsonl"
    if _is_reparse_link(fpath) or not fpath.is_file():
        return 0
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(fpath), flags)
    except OSError:
        return 0
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            return 0
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
            return sum(1 for ln in fh if ln.strip())
    except OSError:
        return 0


def _read_queue_usage_totals(conn: sqlite3.Connection) -> tuple[int, float]:
    has_tbl = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='task_usage'").fetchone()
    if not has_tbl:
        return 0, 0.0
    total_tokens = 0
    total_cost = 0.0
    for r in conn.execute("SELECT tokens_in, tokens_out, cost_usd FROM task_usage").fetchall():
        total_tokens += int(r[0] or 0) + int(r[1] or 0)
        total_cost = round(total_cost + float(r[2] or 0.0), 6)
    return total_tokens, total_cost


def _probe_queue_db_readonly(rig_dir: Path, now: str) -> Dict[str, Any]:
    """Open queue.db once read-only via open_sqlite_readonly to fetch WAL mode, counts, and usage totals."""
    from stigmerig.db_helpers import _is_reparse_link, open_sqlite_readonly

    probe: Dict[str, Any] = {
        "exists": False, "symlink_blocked": False, "wal_mode": False,
        "active_wip": 0, "active_task_ids": [], "pending_review": 0, "expired_leases": 0,
        "total_tokens": 0, "cost_usd": 0.0, "db_error": None,
        "task_ids": None, "done_task_ids": None, "done_tasks": None, "tx_rows": None,
    }
    qpath = rig_dir / "queue.db"
    if _is_reparse_link(rig_dir) or _is_reparse_link(qpath):
        probe["symlink_blocked"] = True
        return probe
    if not qpath.is_file():
        return probe
    probe["exists"] = True
    use_immutable = not qpath.with_name(qpath.name + "-wal").exists() and not qpath.with_name(qpath.name + "-shm").exists()
    try:
        conn = open_sqlite_readonly(qpath, rig_dir, timeout=2.0)
        try:
            if use_immutable:
                with qpath.open("rb") as fh:
                    hdr = fh.read(20)
                probe["wal_mode"] = len(hdr) == 20 and hdr[18:20] == b"\x02\x02"
            else:
                mode = conn.execute("PRAGMA journal_mode;").fetchone()
                probe["wal_mode"] = bool(mode and str(mode[0]).lower() == "wal")
            tasks_data = _scan_queue_tasks(conn)
            probe["active_task_ids"] = tasks_data["active_task_ids"]
            probe["active_wip"] = len(tasks_data["active_task_ids"])
            probe["pending_review"] = tasks_data["pending_review"]
            probe["task_ids"] = tasks_data["task_ids"]
            probe["done_task_ids"] = tasks_data["done_task_ids"]
            probe["done_tasks"] = tasks_data["done_tasks"]
            probe["expired_leases"] = int(conn.execute("SELECT COUNT(*) FROM tasks WHERE status = 'working' AND lease_until IS NOT NULL AND lease_until < ?", (now,)).fetchone()[0])
            probe["tx_rows"] = _read_task_events(conn)
            probe["total_tokens"], probe["cost_usd"] = _read_queue_usage_totals(conn)
        finally:
            conn.close()
    except PermissionError:
        probe["exists"] = False
        probe["symlink_blocked"] = True
    except (sqlite3.DatabaseError, OSError, ValueError) as exc:
        probe["db_error"] = type(exc).__name__
    return probe


def _resolve_rust_sqlite_version() -> Optional[str]:
    """Return bundled Rust SQLite version when _stigmerig_rust is installed, else None."""
    import importlib

    try:
        mod = importlib.import_module("stigmerig._stigmerig_rust")
        return str(mod.sqlite_version())
    except (ImportError, AttributeError):
        return None


_AUDIT_ROWS_UNLOADED: Any = object()


def _append_torn_tx_findings(
    rig_dir: Path,
    q_probe: Dict[str, Any],
    audit_rows: Any,
    issues: List[Dict[str, str]],
    quoted_rig: str,
) -> List[Dict[str, Any]]:
    if q_probe.get("tx_rows") is None:
        return []
    resolved_audit = _read_audit_tx_rows(rig_dir) if audit_rows is _AUDIT_ROWS_UNLOADED else audit_rows
    torn = _detect_torn_coupled_tx_from_data(q_probe, resolved_audit)
    if torn:
        issues.append({
            "level": "WARN",
            "code": "TORN_COUPLED_TX",
            "msg": f"{len(torn)} torn coupled transaction(s) detected (audit.db authoritative)",
            "fix": f"stigmerig --rig-dir {quoted_rig} doctor --fix",
        })
    return torn


def _verify_audit_chunk(
    rig_dir: Path,
    quoted_rig: str,
    issues: List[Dict[str, str]],
) -> tuple[bool, Dict[str, Any], Any]:
    from stigmerig.db_helpers import (
        _build_audit_detailed_from_snapshot,
        _is_reparse_link,
        is_audit_chain_monkeypatched,
        verify_audit_snapshot_readonly,
    )

    apath = rig_dir / "audit.db"
    if _is_reparse_link(rig_dir) or _is_reparse_link(apath):
        issues.append({"level": "FAIL", "code": "audit_symlink_blocked", "msg": "audit.db or rig dir is a symlink/junction", "fix": f"stigmerig --rig-dir {quoted_rig} doctor"})
        return False, {"ok": False, "entries": 0, "merkle_root": ""}, None
    if not apath.is_file():
        issues.append({"level": "FAIL", "code": "missing_audit_db", "msg": "audit.db missing", "fix": f"stigmerig --rig-dir {quoted_rig} init"})
        return False, {"ok": False, "entries": 0, "merkle_root": ""}, None
    if is_audit_chain_monkeypatched():
        from stigmerig.db import StigmeRigDB

        res = StigmeRigDB(rig_dir=rig_dir).verify_audit_chain_detailed()
        audit_rows: Any = _AUDIT_ROWS_UNLOADED
    else:
        snap, chain_ok, msg = verify_audit_snapshot_readonly(rig_dir)
        res = _build_audit_detailed_from_snapshot(snap, None, chain_ok, msg)
        audit_rows = snap["rows"] if snap is not None else None
    audit_info = {"ok": bool(res["ok"]), "entries": int(res["entries"]), "merkle_root": str(res["merkle_root"])}
    a_exists = True
    if not res["ok"]:
        msg_str = str(res["message"])
        code = "audit_symlink_blocked" if msg_str == "audit.db or rig dir is a symlink/junction" else "audit_chain_broken"
        a_exists = code != "audit_symlink_blocked"
        fix = f"stigmerig --rig-dir {quoted_rig} doctor" if code == "audit_symlink_blocked" else f"stigmerig --rig-dir {quoted_rig} audit verify --json"
        issues.append({"level": "FAIL", "code": code, "msg": msg_str, "fix": fix})
    return a_exists, audit_info, audit_rows


def _check_state_and_audit(rig_dir: Path, q_probe: Dict[str, Any]) -> Dict[str, Any]:
    """Chunk 1: queue.db / audit.db presence, WAL mode, and SHA-256 chain status."""
    from stigmerig.term_sanitize import quote_rig_dir_flag

    issues: List[Dict[str, str]] = []
    q_exists = bool(q_probe["exists"])
    wal_ok = bool(q_probe["wal_mode"])
    quoted_rig = quote_rig_dir_flag(rig_dir)
    if q_probe["symlink_blocked"]:
        issues.append({"level": "FAIL", "code": "queue_symlink_blocked", "msg": "queue.db or rig dir is a symlink/junction", "fix": f"stigmerig --rig-dir {quoted_rig} doctor"})
    elif not q_exists:
        issues.append({"level": "FAIL", "code": "missing_queue_db", "msg": "queue.db missing", "fix": f"stigmerig --rig-dir {quoted_rig} init"})
    a_exists, audit_info, audit_rows = _verify_audit_chunk(rig_dir, quoted_rig, issues)
    torn_coupled_tx = _append_torn_tx_findings(rig_dir, q_probe, audit_rows, issues, quoted_rig) if (q_exists and a_exists) else []
    has_fail = any(i["level"] == "FAIL" for i in issues)
    status = "FAIL" if has_fail else ("WARN" if (not wal_ok or issues) else "PASS")
    return {
        "status": status,
        "queue_db": q_exists,
        "audit_db": a_exists,
        "wal_mode": wal_ok,
        "audit_ok": audit_info["ok"],
        "audit_entries": audit_info["entries"],
        "merkle_root_prefix": audit_info["merkle_root"][:16],
        "python_sqlite_version": sqlite3.sqlite_version,
        "rust_sqlite_version": _resolve_rust_sqlite_version(),
        "torn_coupled_tx": torn_coupled_tx,
        "issues": issues,
    }


def _eval_doctor_budget_state(
    rig_dir: Path,
    budgets_ok: bool,
    issues: List[Dict[str, str]],
    q_probe: Optional[Dict[str, Any]] = None,
) -> str:
    if not (budgets_ok and (rig_dir / "queue.db").is_file()):
        return "unconfigured"
    from stigmerig.term_sanitize import quote_rig_dir_flag

    quoted_rig = quote_rig_dir_flag(rig_dir)
    if q_probe is not None and q_probe.get("db_error"):
        issues.append({"level": "FAIL", "code": "budget_db_error", "msg": f"Budget status unavailable: {q_probe['db_error']}", "fix": f"stigmerig --rig-dir {quoted_rig} doctor"})
        return "error"
    from stigmerig.db_helpers import load_budget_envelope
    from stigmerig.rules import evaluate_budget_envelope

    try:
        envelope = load_budget_envelope(rig_dir, fail_closed=True)
        if envelope is None:
            return "unconfigured"
        tokens = int(q_probe["total_tokens"]) if q_probe is not None else 0
        cost = float(q_probe["cost_usd"]) if q_probe is not None else 0.0
        state = str(evaluate_budget_envelope(tokens, cost, envelope).status or "unconfigured")
    except (sqlite3.DatabaseError, OSError, ValueError) as exc:
        issues.append({"level": "FAIL", "code": "budget_db_error", "msg": f"Budget status unavailable: {type(exc).__name__}", "fix": f"stigmerig --rig-dir {quoted_rig} doctor"})
        return "error"
    if state == "halt":
        issues.append({"level": "FAIL", "code": "budget_halt", "msg": "Budget ceiling reached (halt)", "fix": f"stigmerig --rig-dir {quoted_rig} telemetry budget --json"})
    elif state == "downgrade":
        issues.append({"level": "WARN", "code": "budget_downgrade", "msg": "Budget warning threshold reached", "fix": f"stigmerig --rig-dir {quoted_rig} telemetry budget --json"})
    return state


def _check_policy_and_hygiene(rig_dir: Path, q_probe: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Chunk 2: rig.json validity and boolean/count security posture (zero secret values)."""
    from stigmerig.policy import validate_rig_policy

    res = validate_rig_policy(rig_dir, include_escalation=False)
    issues: List[Dict[str, str]] = []
    from stigmerig.term_sanitize import quote_rig_dir_flag

    quoted_rig = quote_rig_dir_flag(rig_dir)
    if not res["rig_json"]:
        first_code = (res["issues"] or [{}])[0].get("code", "invalid_rig_json")
        if first_code == "missing_rig_json":
            issues.append({"level": "WARN", "code": "missing_rig_json", "msg": "rig.json missing (using solo defaults)", "fix": f"stigmerig --rig-dir {quoted_rig} init --profile solo"})
            return {"status": "WARN", "rig_json": False, "teams_configured": False, "budgets_configured": False, "budget_status": "unconfigured", "mcp_rbac_configured": False, "traps_configured": False, "issues": issues}
        issues.append({"level": "FAIL", "code": first_code, "msg": (res["issues"] or [{}])[0].get("message", "Invalid rig.json"), "fix": f"stigmerig --rig-dir {quoted_rig} policy check --json"})
        return {"status": "FAIL", "rig_json": False, "teams_configured": False, "budgets_configured": False, "budget_status": "unconfigured", "mcp_rbac_configured": False, "traps_configured": False, "issues": issues}

    for item in res["issues"]:
        issues.append({"level": item["level"], "code": item["code"], "msg": item["message"], "fix": f"stigmerig --rig-dir {quoted_rig} policy check --json"})
    s = res["summary"]
    budget_state = _eval_doctor_budget_state(rig_dir, bool(s["budgets_configured"]), issues, q_probe)
    rbac_ok = bool(s["mcp_rbac_configured"])
    if not rbac_ok:
        issues.append({
            "level": "WARN",
            "code": "MCP_ROLES_UNSET_READONLY",
            "msg": "mcp.roles is unset; MCP defaults to fail-closed readonly",
            "fix": f"stigmerig --rig-dir {quoted_rig} policy diff --profile team",
        })
    traps_ok = bool(s["traps_configured"])
    if not traps_ok:
        issues.append({"level": "WARN", "code": "no_traps", "msg": "No trap registry configured", "fix": f"stigmerig --rig-dir {quoted_rig} traps seed --pack python"})
    status = "FAIL" if any(i["level"] == "FAIL" for i in issues) else ("WARN" if issues else "PASS")
    return {
        "status": status,
        "rig_json": True,
        "teams_configured": bool(s["teams_configured"]),
        "budgets_configured": bool(s["budgets_configured"]),
        "budget_status": budget_state,
        "mcp_rbac_configured": rbac_ok,
        "traps_configured": traps_ok,
        "issues": issues,
    }


def _probe_orphan_worktrees_readonly(rig_dir: Path, q_probe: Dict[str, Any]) -> List[Dict[str, Any]]:
    repo_root = _resolve_repo_root_if_git(rig_dir)
    if repo_root is None:
        return []
    try:
        from stigmerig.gitops import classify_orphan_worktrees

        active_ids = frozenset(q_probe.get("active_task_ids") or ())
        return classify_orphan_worktrees(repo_root, active_ids, include_prunable=True)
    except (FileNotFoundError, OSError, ValueError, RuntimeError):
        return []


def _append_orphan_worktree_issues(
    orphans: List[Dict[str, Any]],
    issues: List[Dict[str, str]],
    quoted_rig: str,
) -> None:
    for item in orphans:
        cls = str(item.get("classification") or "")
        tid = str(item.get("task_id") or "")
        if cls == "clean_orphan":
            issues.append({
                "level": "WARN",
                "code": "clean_orphan_worktree",
                "msg": f"Clean orphan worktree: {tid}",
                "fix": f"stigmerig --rig-dir {quoted_rig} doctor --fix",
            })
        elif cls == "dirty_orphan":
            issues.append({
                "level": "WARN",
                "code": "DIRTY_ORPHAN_HOLD",
                "msg": f"Dirty orphan worktree quarantined: {tid}",
                "fix": f"Inspect worktree {tid} manually before removal",
            })
        elif cls == "live_pid":
            issues.append({
                "level": "WARN",
                "code": "live_pid_worktree",
                "msg": f"Worktree held by active process or marker: {tid}",
                "fix": f"Wait for active process on {tid} before retrying",
            })


def _dir_bytes_bounded(target: Path, deadline: float) -> int:
    """Measure directory byte size without following symlinks or reparse links."""
    from stigmerig.db_helpers import _is_reparse_link

    total = 0
    stack: List[Path] = [target]
    while stack and time.perf_counter() < deadline:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    if time.perf_counter() >= deadline:
                        break
                    ep = Path(entry.path)
                    if entry.is_symlink() or _is_reparse_link(ep):
                        continue
                    if entry.is_file(follow_symlinks=False):
                        total += entry.stat(follow_symlinks=False).st_size
                    elif entry.is_dir(follow_symlinks=False):
                        stack.append(ep)
        except OSError:
            continue
    return total


def _record_stale_dir(
    seen: Dict[str, Path],
    cand: Path,
    active_upper: set[str],
    *,
    is_symlink: bool = False,
) -> None:
    """Add cand to seen if it is a non-link stale worktree directory."""
    from stigmerig.db_helpers import _is_reparse_link

    if is_symlink or cand.name == ".slots" or cand.name.upper() in active_upper:
        return
    if _is_reparse_link(cand):
        return
    key = os.path.normcase(os.path.abspath(str(cand)))
    if not cand.is_dir():
        seen.setdefault(key, cand)
        return
    seen.setdefault(os.path.normcase(str(cand.resolve())), cand)


def _collect_stale_worktree_dirs(
    repo_root: Path,
    orphans: List[Dict[str, Any]],
    active_ids: frozenset[str],
) -> List[Path]:
    """Return deduplicated stale/orphan worktree directories excluding .slots and active tasks."""
    from stigmerig.db_helpers import _is_reparse_link

    active_upper = {tid.upper() for tid in active_ids}
    seen: Dict[str, Path] = {}
    for item in orphans:
        raw_path = item.get("path") or item.get("worktree_path")
        if raw_path:
            _record_stale_dir(seen, Path(str(raw_path)), active_upper)
    wt_root = repo_root / ".worktrees"
    if wt_root.is_dir() and not _is_reparse_link(wt_root):
        try:
            for entry in os.scandir(wt_root):
                _record_stale_dir(seen, Path(entry.path), active_upper, is_symlink=entry.is_symlink())
        except OSError as exc:
            from stigmerig.result_types import log_suppressed_error

            log_suppressed_error("doctor.stale_worktrees_scan", exc)
    return list(seen.values())


def _measure_stale_worktrees_telemetry(
    rig_dir: Path,
    orphans: List[Dict[str, Any]],
    q_probe: Dict[str, Any],
) -> tuple[int, float]:
    """Compute (stale_worktree_count, stale_worktree_disk_mb) bounded to <150ms."""
    repo_root = _resolve_repo_root_if_git(rig_dir)
    if repo_root is None:
        return 0, 0.0
    active_ids = frozenset(q_probe.get("active_task_ids") or ())
    stale_dirs = _collect_stale_worktree_dirs(repo_root, orphans, active_ids)
    if not stale_dirs:
        return 0, 0.0
    deadline = time.perf_counter() + 0.15
    total_bytes = sum(_dir_bytes_bounded(d, deadline) for d in stale_dirs if d.is_dir())
    return len(stale_dirs), round(total_bytes / (1024.0 * 1024.0), 3)


def _check_queue_and_leases(rig_dir: Path, q_probe: Dict[str, Any]) -> Dict[str, Any]:
    """Chunk 3: active WIP, expired leases, pending review, orphan worktrees, and friction count."""
    from stigmerig.term_sanitize import quote_rig_dir_flag

    quoted_rig = quote_rig_dir_flag(rig_dir)
    issues: List[Dict[str, str]] = []
    if q_probe.get("db_error"):
        issues.append({"level": "FAIL", "code": "queue_db_error", "msg": f"queue.db read failed: {q_probe['db_error']}", "fix": f"stigmerig --rig-dir {quoted_rig} doctor"})
    active_wip = int(q_probe["active_wip"])
    pending_review = int(q_probe["pending_review"])
    expired_leases = int(q_probe["expired_leases"])
    friction_count = _count_friction_lines_safe(rig_dir)
    if expired_leases > 0:
        issues.append({"level": "WARN", "code": "expired_leases", "msg": f"{expired_leases} expired working lease(s)", "fix": f"stigmerig --rig-dir {quoted_rig} task list --status working"})
    orphans = _probe_orphan_worktrees_readonly(rig_dir, q_probe)
    _append_orphan_worktree_issues(orphans, issues, quoted_rig)
    stale_count, stale_disk_mb = _measure_stale_worktrees_telemetry(rig_dir, orphans, q_probe)
    if stale_count > 0 and not any("worktree prune --dry-run" in i.get("fix", "") for i in issues):
        issues.append({
            "level": "WARN",
            "code": "stale_worktrees",
            "msg": f"{stale_count} stale worktree dir(s) ({stale_disk_mb:.3f} MB)",
            "fix": f"stigmerig --rig-dir {quoted_rig} worktree prune --dry-run",
        })
    status = "FAIL" if any(i["level"] == "FAIL" for i in issues) else ("WARN" if issues else "PASS")
    return {
        "status": status,
        "active_wip": active_wip,
        "pending_review": pending_review,
        "expired_leases": expired_leases,
        "friction_count": friction_count,
        "orphan_worktrees": orphans,
        "stale_worktree_count": stale_count,
        "stale_worktree_disk_mb": stale_disk_mb,
        "issues": issues,
    }


def _check_skills_posture(rig_dir: Path, issues: List[Dict[str, str]], *, strict: bool = False) -> Dict[str, Any]:
    """Read-only installed skill drift and version check (lazy import)."""
    try:
        from stigmerig.skills_installer import summarize_installed_skills

        ws_root = Path(rig_dir).resolve().parent
        summary = summarize_installed_skills(ws_root, pack="all", harness="auto", scope="project")
    except (ImportError, OSError, ValueError) as exc:
        issues.append({"level": "FAIL", "code": "skills_unsafe_path", "msg": f"Skills check failed: {type(exc).__name__}", "fix": "stigmerig install --check --pack all --json"})
        return {"ok": False, "error_type": type(exc).__name__, "total": 0, "installed": 0, "ok_count": 0, "outdated_count": 0, "modified_count": 0, "missing_count": 0, "version_drift_count": 0, "bundled_version": "unknown"}
    if summary["outdated_count"] > 0 or summary["modified_count"] > 0:
        issues.append({"level": "WARN", "code": "skills_drift", "msg": f"Skills drift: outdated={summary['outdated_count']} modified={summary['modified_count']}", "fix": "stigmerig install --pack all --sync"})
    elif summary["total"] > 0 and summary["installed"] == 0:
        issues.append({"level": "WARN", "code": "skills_missing", "msg": "No StigmeRig skills installed in project", "fix": "stigmerig install --pack all --apply"})
    elif strict and summary.get("version_drift_count", 0) > 0:
        issues.append({"level": "WARN", "code": "skills_version_drift", "msg": f"Skills version drift: {summary['version_drift_count']} skill(s) stamped != v{summary['bundled_version']}", "fix": "stigmerig install --pack all --sync"})
    return {k: v for k, v in summary.items() if k != "results"}


def run_rig_doctor(rig_dir: Path, *, check_skills: bool = False, strict: bool = False) -> Dict[str, Any]:
    """Run read-only 4-chunk health triage on a StigmeRig directory."""
    t0 = time.perf_counter()
    q_probe = _probe_queue_db_readonly(rig_dir, _utc_now_iso())
    c1 = _check_state_and_audit(rig_dir, q_probe)
    c2 = _check_policy_and_hygiene(rig_dir, q_probe)
    if check_skills:
        c2["skills"] = _check_skills_posture(rig_dir, c2["issues"], strict=strict)
        if any(i["level"] == "FAIL" for i in c2["issues"]):
            c2["status"] = "FAIL"
        elif c2["issues"] and c2["status"] == "PASS":
            c2["status"] = "WARN"
    c3 = _check_queue_and_leases(rig_dir, q_probe)
    all_issues = [*c1["issues"], *c2["issues"], *c3["issues"]]
    if any(i["level"] == "FAIL" for i in all_issues):
        verdict = "critical"
    elif all_issues:
        verdict = "warn"
    else:
        verdict = "healthy"
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    next_action = all_issues[0]["fix"] if all_issues else "No action needed"
    return {
        "status": verdict,
        "elapsed_ms": elapsed_ms,
        "stale_worktree_count": c3["stale_worktree_count"],
        "stale_worktree_disk_mb": c3["stale_worktree_disk_mb"],
        "state_and_audit": c1,
        "policy_and_hygiene": c2,
        "queue_and_leases": c3,
        "verdict": {"status": verdict, "issue_count": len(all_issues), "next_action": next_action},
    }


def format_doctor_text(report: Dict[str, Any]) -> str:
    """Render concise 4-chunk Cowan terminal triage output."""
    c1, c2, c3, v = report["state_and_audit"], report["policy_and_hygiene"], report["queue_and_leases"], report["verdict"]
    c2_line = f"[{c2['status']}] Policy & Hygiene: rig={c2['rig_json']} teams={c2['teams_configured']} budget={c2['budget_status']} rbac={c2['mcp_rbac_configured']} traps={c2['traps_configured']}"
    if isinstance(c2.get("skills"), dict):
        sk = c2["skills"]
        c2_line += f" skills=ok:{sk.get('ok_count', 0)}/outdated:{sk.get('outdated_count', 0)}/modified:{sk.get('modified_count', 0)}/missing:{sk.get('missing_count', 0)}@v{sk.get('bundled_version', '?')}"
    lines = [
        f"[{c1['status']}] State & Audit: queue={c1['queue_db']} audit={c1['audit_ok']} entries={c1['audit_entries']} wal={c1['wal_mode']}",
        c2_line,
        f"[{c3['status']}] Queue & Leases: active={c3['active_wip']} review={c3['pending_review']} expired={c3['expired_leases']} friction={c3['friction_count']}",
        f"[VERDICT] status={v['status']} issues={v['issue_count']} elapsed={report['elapsed_ms']}ms next=\"{v['next_action']}\"",
    ]
    for chunk in (c1, c2, c3):
        for iss in chunk["issues"]:
            lines.append(f"  [{iss['level']}] {iss['msg']} -> {iss['fix']}")
    if str(report.get("status") or "").lower() != "healthy":
        hint = "stigmerig doctor --fix --dry-run" if any(c["issues"] for c in (c1, c2, c3)) else "stigmerig doctor --guided"
        lines.append(f"  Fix: {hint}")
    return "\n".join(lines)


def format_doctor_compact(report: Dict[str, Any]) -> str:
    """Render single-line CI triage summary without echoing secret or path values."""
    c1, c2, c3 = report["state_and_audit"], report["policy_and_hygiene"], report["queue_and_leases"]
    all_issues = [*c1["issues"], *c2["issues"], *c3["issues"]]
    fail_n = sum(1 for i in all_issues if i["level"] == "FAIL")
    warn_n = sum(1 for i in all_issues if i["level"] == "WARN")
    audit = "ok" if c1["audit_ok"] else "fail"
    verdict = str(report["status"]).upper()
    ms = float(report["elapsed_ms"])
    return f"DOCTOR [{verdict}] audit={audit} policy={c2['status']} wip={c3['active_wip']} expired={c3['expired_leases']} fail={fail_n} warn={warn_n} ({ms:.1f}ms)"


def build_doctor_fix_preview(report: Dict[str, Any]) -> Dict[str, Any]:
    """Return read-only remediation steps ordered FAIL before WARN (zero disk writes)."""
    raw_issues = [
        *report["state_and_audit"]["issues"],
        *report["policy_and_hygiene"]["issues"],
        *report["queue_and_leases"]["issues"],
    ]
    ordered = sorted(raw_issues, key=lambda i: 0 if i.get("level") == "FAIL" else 1)
    steps = [
        {"order": idx, "level": i["level"], "code": i["code"], "msg": i["msg"], "fix": i["fix"]}
        for idx, i in enumerate(ordered, start=1)
    ]
    fail_n = sum(1 for i in steps if i["level"] == "FAIL")
    warn_n = sum(1 for i in steps if i["level"] == "WARN")
    raw_status = report.get("status")
    status = raw_status if isinstance(raw_status, str) and raw_status else "critical"
    return {
        "ok": status != "critical",
        "status": status,
        "read_only": True,
        "total_fixes": len(steps),
        "fail_count": fail_n,
        "warn_count": warn_n,
        "steps": steps,
    }


def _sanitize_cowan_line(text: str) -> str:
    import re

    no_osc = re.sub(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)", "", str(text or ""))
    no_csi = re.sub(r"(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]", "", no_osc)
    no_bidi = re.sub(r"[\u202a-\u202e\u2066-\u2069]", "", no_csi)
    return re.sub(r"[\r\n\t\x00-\x1f\x7f-\x9f]+", " ", no_bidi).strip()


def _quote_rig_dir_flag(cmd: str) -> str:
    import re
    import shlex

    clean = _sanitize_cowan_line(cmd)
    m = re.match(
        r"^(stigmerig\s+--rig-dir\s+)(.+?)(\s+(?:init|doctor|audit|telemetry|policy|traps|task|health|secrets|gate|press|plan|guide|install|ui|refocus|board|checkpoint|worktree|escalation|pushback|mcp)(?:\s.*)?)$",
        clean,
    )
    if not m:
        return clean
    val = m.group(2)
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return clean
    return f"{m.group(1)}{shlex.quote(val)}{m.group(3)}"


def _doctor_after_state(code: str) -> str:
    c = str(code or "").lower()
    if "audit" in c:
        return "Audit chain passes integrity check."
    if "policy" in c or "rig" in c:
        return "Policy passes strict schema validation."
    if "lease" in c or "wip" in c:
        return "Active leases are healthy and within bounds."
    if "skill" in c:
        return "Installed skills match bundled version."
    return "Doctor check reports healthy status."


def build_doctor_guided_preview(report: Dict[str, Any]) -> Dict[str, Any]:
    """Build read-only, Cowan-bounded (<=4 cards) plain-English repair previews (zero disk writes)."""
    preview = build_doctor_fix_preview(report)
    steps = list(preview.get("steps") or ())
    shown = steps[:4]
    truncated = max(0, len(steps) - 4)
    cards = [
        {
            "order": st["order"],
            "level": _sanitize_cowan_line(str(st["level"])),
            "code": _sanitize_cowan_line(str(st["code"])),
            "before_state": _sanitize_cowan_line(str(st["msg"])),
            "after_state": _doctor_after_state(str(st["code"])),
            "plain_english": f"{_sanitize_cowan_line(str(st['msg']))} Run the command below to move to a clean state.",
            "copy_command": _quote_rig_dir_flag(str(st["fix"])),
        }
        for st in shown
    ]
    next_cmd = "stigmerig doctor --fix --dry-run" if steps else "stigmerig doctor --compact"
    cowan = [f"Doctor Guided: {preview['status'].upper()} (fixes={preview['total_fixes']}, fail={preview['fail_count']}, warn={preview['warn_count']})"]
    if cards:
        top = cards[0]
        extra = f" (+{len(steps) - 1} more)" if len(steps) > 1 else ""
        cowan.append(_sanitize_cowan_line(f"  Top: [{top['level']}] {top['before_state']}{extra}"))
        cowan.append(f"  After: {top['after_state']}")
    else:
        cowan.append("  No repairs needed; workspace checks are healthy.")
    cowan.append(f"  Fix: {next_cmd}")
    return {
        "schema_version": 1,
        "mode": "guided",
        "read_only": True,
        "ok": preview["ok"],
        "status": preview["status"],
        "total_fixes": preview["total_fixes"],
        "truncated_steps": truncated,
        "cards": cards,
        "cowan_summary": cowan,
        "next_command": next_cmd,
    }


def format_doctor_guided_text(guided: Dict[str, Any]) -> str:
    """Render concise Cowan-capped (<=4 lines) plain-English doctor guided preview."""
    lines = [_sanitize_cowan_line(str(ln)) for ln in (guided.get("cowan_summary") or ())[:4]]
    return "\n".join(lines)


def format_doctor_fix_preview_text(preview: Dict[str, Any]) -> str:
    """Render concise read-only numbered remediation plan."""
    steps = preview.get("steps") or ()
    if not steps:
        return "Doctor Fix Preview (read-only): No remediation actions needed."
    lines = [f"Doctor Fix Preview (read-only, total={preview['total_fixes']}, fail={preview['fail_count']}, warn={preview['warn_count']}):"]
    for st in steps:
        lines.append(f"  {st['order']}. [{st['level']}] {st['code']}: {st['msg']} -> {st['fix']}")
    return "\n".join(lines)


def _redact_md_paths(text: str) -> str:
    import re
    from stigmerig.db_helpers import _escape_md_cell

    cleaned = re.sub(r"(--rig-dir\s+)(?:'(?:[^']|'\\''|'\"'\"')*'|\"[^\"]*\"|\S+)", r"\1<rig_dir>", str(text or ""))
    cleaned = re.sub(r"(?:[A-Za-z]:\\|\\\\)[^\s`\"'|]+", "<redacted_path>", cleaned)
    cleaned = re.sub(r"(?<![A-Za-z0-9_:])/(?:[^\s`\"'|]+)", "<redacted_path>", cleaned)
    cleaned = re.sub(r"(?:~?/\.config|secrets/|\.env[^\s`\"'|]*)", "<redacted_path>", cleaned, flags=re.IGNORECASE)
    return _escape_md_cell(cleaned).replace("`", "'")


def _format_doctor_md_table(report: Dict[str, Any]) -> List[str]:
    c1, c2, c3, v = report["state_and_audit"], report["policy_and_hygiene"], report["queue_and_leases"], report["verdict"]
    verdict_u = str(v["status"]).upper()
    c2_sum = f"rig={c2['rig_json']}, teams={c2['teams_configured']}, budget={c2['budget_status']}, rbac={c2['mcp_rbac_configured']}, traps={c2['traps_configured']}"
    if isinstance(c2.get("skills"), dict):
        sk = c2["skills"]
        c2_sum += f", skills=ok:{sk.get('ok_count', 0)}/drift:{sk.get('version_drift_count', 0)}@v{sk.get('bundled_version', '?')}"
    return [
        f"## StigmeRig Doctor (`{verdict_u}`)",
        "",
        "| Chunk | Status | Summary |",
        "| :--- | :--- | :--- |",
        f"| 1. State & Audit | `{c1['status']}` | queue={c1['queue_db']}, audit={c1['audit_ok']}, entries={c1['audit_entries']}, wal={c1['wal_mode']} |",
        f"| 2. Policy & Hygiene | `{c2['status']}` | {c2_sum} |",
        f"| 3. Queue & Leases | `{c3['status']}` | active={c3['active_wip']}, review={c3['pending_review']}, expired={c3['expired_leases']}, friction={c3['friction_count']} |",
        f"| 4. Verdict | `{verdict_u}` | issues={v['issue_count']}, elapsed={report['elapsed_ms']}ms, next={_redact_md_paths(v['next_action'])} |",
    ]


_DOCTOR_FIX_BLOCKERS: frozenset[str] = frozenset({
    "queue_symlink_blocked",
    "audit_symlink_blocked",
    "skills_unsafe_path",
    "audit_chain_broken",
    "missing_queue_db",
    "missing_audit_db",
    "queue_db_error",
    "budget_db_error",
    "budget_halt",
    "invalid_rig_json",
})


def _has_unsafe_doctor_fix_path(rig_dir: Path) -> bool:
    from stigmerig.db_helpers import _is_reparse_link

    checks = [rig_dir, *(p for p in rig_dir.parents if p.exists())]
    for name in ("rig.json", "traps.json", "queue.db", "audit.db"):
        base = rig_dir / name
        checks.append(base)
        if name.endswith(".db"):
            checks.extend(base.with_name(base.name + suf) for suf in ("-wal", "-shm", "-journal"))
    return any(_is_reparse_link(p) for p in checks)


def _doctor_fix_preflight(rig_dir: Path, report: Dict[str, Any]) -> Optional[str]:
    if _has_unsafe_doctor_fix_path(rig_dir):
        return "symlink_blocked"
    all_issues = [
        *report["state_and_audit"]["issues"],
        *report["policy_and_hygiene"]["issues"],
        *report["queue_and_leases"]["issues"],
    ]
    for iss in all_issues:
        code = str(iss.get("code") or "")
        if code in _DOCTOR_FIX_BLOCKERS:
            return code
    return None


def _write_rig_json_exclusive(cfg_path: Path, content: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(cfg_path), flags, 0o644)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(content)
    finally:
        if fd >= 0:
            os.close(fd)


def _reclaim_expired_leases_tx(rig_dir: Path) -> tuple[bool, Dict[str, Any]]:
    from stigmerig.db import StigmeRigDB

    db = StigmeRigDB(rig_dir=rig_dir)
    reclaimed: List[str] = []

    def _queue_fn(conn: sqlite3.Connection, tx_now: str) -> Optional[List[tuple[str, str, str, str, str]]]:
        rows = conn.execute(
            "SELECT id, claimed_by, lease_until FROM tasks "
            "WHERE status = 'working' AND lease_until IS NOT NULL AND lease_until < ?",
            (tx_now,),
        ).fetchall()
        specs: List[tuple[str, str, str, str, str]] = []
        for tid_raw, owner, lease_until in rows:
            tid = str(tid_raw)
            cur = conn.execute(
                "UPDATE tasks SET status = 'todo', claimed_by = NULL, lease_until = NULL, "
                "version = version + 1, updated_at = ? "
                "WHERE id = ? AND status = 'working' AND lease_until IS NOT NULL AND lease_until < ?",
                (tx_now, tid, tx_now),
            )
            if cur.rowcount != 1:
                continue
            payload = json.dumps({"reason": "expired_lease_reclaimed", "previous_owner": owner, "expired_lease_until": lease_until})
            conn.execute(
                "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) VALUES (?, 'status_todo', ?, ?, ?)",
                (tid, "doctor_fix", payload, tx_now),
            )
            specs.append((tid, "status_todo", "doctor_fix", "verified", payload))
            reclaimed.append(tid)
        return specs or None

    ok, _ = db._run_coupled_queue_audit_tx(_queue_fn, now=_utc_now_iso())
    if ok:
        db.sync_board()
    return True, {"action": "reclaim_expired_leases", "status": "applied", "reclaimed": reclaimed}


def _recover_git_locks_fix(repo_root: Optional[Path]) -> tuple[bool, Dict[str, Any]]:
    if repo_root is None:
        return False, {"action": "recover_git_locks", "status": "skipped", "reason": "not_git_repo"}
    from stigmerig.gitops import recover_git_locks

    res = recover_git_locks(repo_root, include_all_locks=True, dry_run=False, force=False)
    if res.get("ok"):
        return True, {"action": "recover_git_locks", "status": "applied", "removed": res.get("removed", [])}
    return False, {"action": "recover_git_locks", "status": "skipped", "reason": str(res.get("status") or "BLOCKED")}


def _quarantine_entry(item: Dict[str, Any], code: str, reason: str) -> Dict[str, Any]:
    return {
        "task_id": str(item.get("task_id") or ""),
        "path": str(item.get("path") or ""),
        "code": code,
        "reason": reason,
        "status": "quarantined",
    }


def _reconcile_orphan_worktrees_fix(rig_dir: Path, repo_root: Optional[Path]) -> tuple[bool, Dict[str, Any]]:
    if repo_root is None:
        return False, {"action": "reconcile_orphan_worktrees", "status": "skipped", "reason": "not_git_repo"}
    from stigmerig.gitops import classify_orphan_worktrees, prune_clean_orphan_worktree

    q_probe = _probe_queue_db_readonly(rig_dir, _utc_now_iso())
    orphans = classify_orphan_worktrees(repo_root, frozenset(q_probe.get("active_task_ids") or ()))
    removed: List[str] = []
    quarantined: List[Dict[str, Any]] = []
    for item in orphans:
        cls = str(item.get("classification") or "")
        if cls == "dirty_orphan":
            quarantined.append(_quarantine_entry(item, "DIRTY_ORPHAN_HOLD", "DIRTY_ORPHAN_HOLD"))
        elif cls == "live_pid":
            quarantined.append(_quarantine_entry(item, "LIVE_PID_HOLD", str(item.get("reason") or "LIVE_PID_HOLD")))
        else:
            res = prune_clean_orphan_worktree(repo_root, item["path"], dry_run=False)
            if res.get("status") == "REMOVED":
                removed.append(str(item.get("path") or ""))
            elif res.get("status") == "DIRTY_ORPHAN_HOLD":
                quarantined.append(_quarantine_entry(item, "DIRTY_ORPHAN_HOLD", "DIRTY_ORPHAN_HOLD"))
            else:
                quarantined.append(_quarantine_entry(item, "LIVE_PID_HOLD", str(res.get("error") or res.get("status") or "BLOCKED")))
    status = "applied" if (removed or not quarantined) else "quarantined"
    return True, {"action": "reconcile_orphan_worktrees", "status": status, "removed": removed, "quarantined": quarantined}


def _load_existing_torn_hashes(rig_dir: Path) -> set[str]:
    from stigmerig.db_helpers import _is_reparse_link, open_sqlite_readonly

    apath = rig_dir / "audit.db"
    if _is_reparse_link(rig_dir) or _is_reparse_link(apath) or not apath.is_file():
        return set()
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = open_sqlite_readonly(apath, rig_dir, timeout=2.0)
        if not _table_exists(conn, "audit_log"):
            return set()
        rows = conn.execute("SELECT payload_hash FROM audit_log WHERE action = 'TORN_COUPLED_TX'").fetchall()
        return {str(r[0]) for r in rows}
    except (PermissionError, sqlite3.DatabaseError, OSError, ValueError):
        return set()
    finally:
        if conn is not None:
            conn.close()


def _repair_torn_coupled_tx_fix(rig_dir: Path) -> tuple[bool, Dict[str, Any]]:
    import hashlib
    from stigmerig.db import StigmeRigDB

    findings = detect_torn_coupled_tx(rig_dir)
    if not findings:
        return True, {"action": "repair_torn_coupled_tx", "status": "applied", "repaired": 0}
    seen_hashes = _load_existing_torn_hashes(rig_dir)
    db = StigmeRigDB(rig_dir=rig_dir)
    repaired = 0
    for f in findings:
        payload = json.dumps({
            "authoritative": "audit.db",
            "direction": f["direction"],
            "original_timestamp": f["timestamp"],
            "original_action": f["action"],
        }, sort_keys=True)
        ph = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        if ph in seen_hashes:
            continue
        db.log_audit(f["task_id"], "TORN_COUPLED_TX", "doctor_fix", "repaired", payload=payload)
        seen_hashes.add(ph)
        repaired += 1
    return True, {"action": "repair_torn_coupled_tx", "status": "applied", "repaired": repaired}


def _apply_enable_wal_fix(rig_dir: Path, _repo_root: Optional[Path]) -> tuple[bool, Dict[str, Any]]:
    from stigmerig.db import StigmeRigDB

    if not (rig_dir / "queue.db").is_file() or not (rig_dir / "audit.db").is_file():
        return False, {"action": "enable_wal", "status": "skipped", "reason": "missing_db"}
    db = StigmeRigDB(rig_dir=rig_dir)
    for getter in (db.get_queue_conn, db.get_audit_conn):
        with getter() as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
    return True, {"action": "enable_wal", "status": "applied"}


def _apply_init_solo_rig_json_fix(rig_dir: Path, _repo_root: Optional[Path]) -> tuple[bool, Dict[str, Any]]:
    from stigmerig.db_helpers import DEFAULT_RIG_JSON_TEMPLATE

    _write_rig_json_exclusive(rig_dir / "rig.json", DEFAULT_RIG_JSON_TEMPLATE)
    return True, {"action": "init_solo_rig_json", "status": "applied"}


def _apply_seed_traps_fix(rig_dir: Path, _repo_root: Optional[Path]) -> tuple[bool, Dict[str, Any]]:
    from stigmerig.traps_engine import seed_starter_traps

    seed_starter_traps(rig_dir / "traps.json", pack="python", status="promoted")
    return True, {"action": "seed_traps", "status": "applied"}


def _apply_sync_skills_fix(rig_dir: Path, _repo_root: Optional[Path]) -> tuple[bool, Dict[str, Any]]:
    from stigmerig.skills_installer import install_skills

    res = install_skills(rig_dir.parent, pack="all", harness="auto", scope="project", mode="sync", force=False)
    blocked_mod = (not res.get("ok", True)) or any(
        r.get("action") == "blocked_modified" for r in (res.get("results") or ())
    )
    if blocked_mod:
        return False, {"action": "sync_skills", "status": "skipped", "reason": "blocked_modified"}
    return True, {"action": "sync_skills", "status": "applied"}


_DOCTOR_FIX_HANDLERS: Dict[str, Any] = {
    "enable_wal": _apply_enable_wal_fix,
    "init_solo_rig_json": _apply_init_solo_rig_json_fix,
    "seed_traps": _apply_seed_traps_fix,
    "sync_skills": _apply_sync_skills_fix,
    "reclaim_expired_leases": lambda rig_dir, _rr: _reclaim_expired_leases_tx(rig_dir),
    "recover_git_locks": lambda _rig, rr: _recover_git_locks_fix(rr),
    "reconcile_orphan_worktrees": _reconcile_orphan_worktrees_fix,
    "repair_torn_coupled_tx": lambda rig_dir, _rr: _repair_torn_coupled_tx_fix(rig_dir),
}


def _apply_one_doctor_fix(
    rig_dir: Path,
    action: str,
    *,
    dry_run: bool,
    repo_root: Optional[Path] = None,
) -> tuple[bool, Dict[str, Any]]:
    if dry_run:
        return True, {"action": action, "status": "planned"}
    if _has_unsafe_doctor_fix_path(rig_dir):
        return False, {"action": action, "status": "skipped", "reason": "symlink_blocked"}
    handler = _DOCTOR_FIX_HANDLERS.get(action)
    if handler is None:
        return False, {"action": action, "status": "skipped", "reason": "unknown_action"}
    try:
        return handler(rig_dir, repo_root)
    except (OSError, PermissionError, ValueError, RuntimeError, sqlite3.DatabaseError) as exc:
        return False, {"action": action, "status": "skipped", "reason": type(exc).__name__}


def _has_git_lock_files(repo_root: Optional[Path]) -> bool:
    if repo_root is None:
        return False
    try:
        from stigmerig.gitops import recover_git_locks

        res = recover_git_locks(repo_root, include_all_locks=True, dry_run=True)
        return bool(res.get("lock_files"))
    except (FileNotFoundError, OSError, ValueError, RuntimeError):
        return False


def _plan_doctor_fix_actions(
    report: Dict[str, Any],
    check_skills: bool,
    *,
    repo_root: Optional[Path] = None,
) -> List[str]:
    codes = {
        str(iss.get("code") or "")
        for chunk in ("state_and_audit", "policy_and_hygiene", "queue_and_leases")
        for iss in report[chunk]["issues"]
    }
    actions: List[str] = []
    if not report["state_and_audit"].get("wal_mode", True):
        actions.append("enable_wal")
    if "missing_rig_json" in codes:
        actions.append("init_solo_rig_json")
    if "no_traps" in codes:
        actions.append("seed_traps")
    if check_skills and (codes & {"skills_drift", "skills_version_drift"}):
        actions.append("sync_skills")
    if int(report["queue_and_leases"].get("expired_leases") or 0) > 0:
        actions.append("reclaim_expired_leases")
    if _has_git_lock_files(repo_root):
        actions.append("recover_git_locks")
    if report.get("orphan_worktrees") or report["queue_and_leases"].get("orphan_worktrees"):
        actions.append("reconcile_orphan_worktrees")
    if report.get("torn_coupled_tx") or report["state_and_audit"].get("torn_coupled_tx"):
        actions.append("repair_torn_coupled_tx")
    return actions


def build_doctor_autofix_preview(
    rig_dir: Path,
    report: Dict[str, Any],
    *,
    check_skills: bool = False,
) -> Dict[str, Any]:
    """Build a read-only doctor --fix preview from an existing doctor report."""
    status = str(report.get("status", "unknown"))
    blocked = _doctor_fix_preflight(rig_dir, report)
    if blocked is not None:
        return {
            "ok": False,
            "exit_code": 2,
            "dry_run": True,
            "blocked_reason": blocked,
            "planned_actions": [],
            "planned_count": 0,
            "before_status": status,
        }
    repo_root = _resolve_repo_root_if_git(rig_dir)
    planned = _plan_doctor_fix_actions(report, check_skills, repo_root=repo_root)
    return {
        "ok": True,
        "exit_code": 0,
        "dry_run": True,
        "blocked_reason": None,
        "planned_actions": planned,
        "planned_count": len(planned),
        "before_status": status,
    }


def run_rig_doctor_fix(
    rig_dir: Path,
    *,
    check_skills: bool = False,
    dry_run: bool = False,
    strict: bool = False,
) -> Dict[str, Any]:
    """Apply safe allowlisted idempotent doctor fixes, failing closed on unsafe states."""
    before = run_rig_doctor(rig_dir, check_skills=check_skills, strict=strict)
    blocked = _doctor_fix_preflight(rig_dir, before)
    if blocked is not None:
        return {
            "ok": False, "exit_code": 2, "dry_run": dry_run, "blocked_reason": blocked,
            "applied": [], "skipped": [], "quarantined": [],
            "before_status": before["status"], "after_status": before["status"],
        }
    repo_root = _resolve_repo_root_if_git(rig_dir)
    planned = _plan_doctor_fix_actions(before, check_skills, repo_root=repo_root)
    applied: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    quarantined: List[Dict[str, Any]] = []
    for action in planned:
        did_apply, rec = _apply_one_doctor_fix(rig_dir, action, dry_run=dry_run, repo_root=repo_root)
        if rec.get("quarantined"):
            quarantined.extend(rec["quarantined"])
        clean_rec = {k: v for k, v in rec.items() if k != "quarantined"}
        if rec.get("status") == "quarantined":
            if rec.get("removed"):
                applied.append(clean_rec)
        elif did_apply:
            applied.append(clean_rec)
        else:
            skipped.append(clean_rec)
    after_status = before["status"] if dry_run else run_rig_doctor(rig_dir, check_skills=check_skills, strict=strict)["status"]
    failed = bool(skipped) or (not dry_run and (after_status == "critical" or (strict and after_status != "healthy")))
    return {
        "ok": not failed, "exit_code": 1 if failed else 0, "dry_run": dry_run, "blocked_reason": None,
        "applied": applied, "skipped": skipped, "quarantined": quarantined,
        "before_status": before["status"], "after_status": after_status,
    }


def format_doctor_fix_text(result: Dict[str, Any]) -> str:
    """Render concise Cowan-bounded (<=4 line) doctor --fix summary."""
    mode = "BLOCKED" if result.get("blocked_reason") else ("DRY_RUN" if result.get("dry_run") else ("FAILED" if not result.get("ok") else "APPLIED"))
    quarantined = result.get("quarantined") or ()
    q_part = f", quarantined={len(quarantined)}" if quarantined else ""
    lines = [
        f"Doctor Fix: {mode} (before={result['before_status']}, after={result['after_status']}, "
        f"applied={len(result['applied'])}, skipped={len(result['skipped'])}{q_part})"
    ]
    if result.get("blocked_reason"):
        lines.append(f"  blocked_reason: {result['blocked_reason']}")
    if result.get("applied"):
        lines.append("  applied: " + ", ".join(str(a["action"]) for a in result["applied"]))
    if result.get("skipped"):
        lines.append("  skipped: " + ", ".join(f"{s['action']}({s.get('reason', 'skipped')})" for s in result["skipped"]))
    if quarantined and len(lines) < 4:
        lines.append("  quarantined: " + ", ".join(f"{q.get('task_id', '?')}({q.get('reason', 'quarantined')})" for q in quarantined))
    return "\n".join(lines[:4])


def format_doctor_markdown(report: Dict[str, Any]) -> str:
    """Render redacted 4-chunk GitHub/PR-ready Markdown health triage report."""
    lines = _format_doctor_md_table(report)
    raw_issues = [
        *report["state_and_audit"]["issues"],
        *report["policy_and_hygiene"]["issues"],
        *report["queue_and_leases"]["issues"],
    ]
    if raw_issues:
        ordered = sorted(raw_issues, key=lambda i: 0 if i.get("level") == "FAIL" else 1)
        lines.extend(["", "### Remediation", ""])
        for iss in ordered:
            lines.append(f"- **[{iss['level']}]** `{iss['code']}`: {_redact_md_paths(iss['msg'])} -> `{_redact_md_paths(iss['fix'])}`")
    return "\n".join(lines)


def _read_release_text_safe(path: Path) -> Optional[str]:
    from stigmerig.safe_io import read_regular_nonlink_text

    if not path.is_file():
        return None
    try:
        return read_regular_nonlink_text(path, max_bytes=2 * 1024 * 1024, errors="strict")
    except ValueError:
        return None


_RELEASE_UNSET: Any = object()


def _check_release_editable_version(repo_root: Path, pyproj_txt: Any = _RELEASE_UNSET) -> Dict[str, str]:
    import importlib.metadata
    import re

    expected = ""
    raw_pyproj = _read_release_text_safe(repo_root / "pyproject.toml") if pyproj_txt is _RELEASE_UNSET else pyproj_txt
    if raw_pyproj:
        m = re.search(r'(?m)^version\s*=\s*["\']([^"\']+)["\']', raw_pyproj)
        expected = m.group(1) if m else ""
    if not expected:
        init_txt = _read_release_text_safe(repo_root / "src" / "stigmerig" / "__init__.py")
        if init_txt:
            m = re.search(r'(?m)^__version__\s*=\s*["\']([^"\']+)["\']', init_txt)
            expected = m.group(1) if m else ""
    try:
        installed = importlib.metadata.version("stigmerig")
    except importlib.metadata.PackageNotFoundError:
        return {"id": "editable_version_parity", "status": "warn", "detail": "stigmerig package metadata not installed"}
    if expected and installed != expected:
        return {
            "id": "editable_version_parity",
            "status": "fail",
            "detail": f"installed={installed} != repo={expected}",
            "hint": "pip install --no-build-isolation --no-deps -e .",
        }
    return {"id": "editable_version_parity", "status": "ok", "detail": f"version={installed}"}


def _check_release_versioning_delegate(rig_dir: Path, repo_root: Path) -> Optional[Dict[str, str]]:
    from stigmerig.safe_io import has_ancestor_reparse_link, is_reparse_or_junction, read_regular_nonlink_json

    rig_json = rig_dir / "rig.json"
    if has_ancestor_reparse_link(rig_json) or is_reparse_or_junction(rig_json):
        return {"id": "readme_pin_parity", "status": "fail", "detail": "rig.json symlink/junction blocked"}
    if not rig_json.is_file():
        return None
    try:
        raw = read_regular_nonlink_json(rig_json)
    except ValueError as exc:
        return {"id": "readme_pin_parity", "status": "fail", "detail": f"rig.json unsafe: {exc}"}
    if raw.get("versioning") is None:
        return None
    from stigmerig.versioning import check_version_targets, load_versioning_config

    try:
        cfg = load_versioning_config(raw)
        if cfg is None:
            return None
        rep = check_version_targets(repo_root, cfg)
    except ValueError as exc:
        return {"id": "readme_pin_parity", "status": "fail", "detail": str(exc)}
    if rep.ok:
        return {"id": "readme_pin_parity", "status": "ok", "detail": f"version={rep.version} targets={len(rep.targets)}"}
    return {"id": "readme_pin_parity", "status": "fail", "detail": "; ".join(rep.issues)[:120] or "target drift"}


def _check_release_readme_pin(repo_root: Path, pyproj_txt: Any = _RELEASE_UNSET) -> Dict[str, str]:
    import re

    raw_pyproj = _read_release_text_safe(repo_root / "pyproject.toml") if pyproj_txt is _RELEASE_UNSET else pyproj_txt
    readme_txt = _read_release_text_safe(repo_root / "README.md")
    if raw_pyproj is None or readme_txt is None:
        return {"id": "readme_pin_parity", "status": "warn", "detail": "pyproject.toml or README.md absent or unsafe"}
    m_ver = re.search(r'(?m)^version\s*=\s*["\']([^"\']+)["\']', raw_pyproj)
    expected = m_ver.group(1) if m_ver else ""
    pins = re.findall(r"git\+https://github\.com/[^\s\"')`]+@v(\d+\.\d+\.\d+)", readme_txt)
    bad = [p for p in pins if expected and p != expected]
    if bad:
        return {"id": "readme_pin_parity", "status": "fail", "detail": f"README pins {bad} != {expected}"}
    return {"id": "readme_pin_parity", "status": "ok", "detail": f"pins={pins or ['none']}"}


def _extract_toml_key_safe(text: Optional[str], path: str, table: str, key: str = "version") -> str:
    from stigmerig.versioning import VersionTarget, _extract_toml

    if not text:
        return ""
    vals, err = _extract_toml(text, VersionTarget(path, "toml", table=table, key=key))
    if err is None and vals:
        return vals[0]
    return ""


def _check_release_cargo_version(repo_root: Path, pyproj_txt: Any = _RELEASE_UNSET) -> Dict[str, str]:
    import re

    cargo_txt = _read_release_text_safe(repo_root / "Cargo.toml")
    if cargo_txt is None:
        return {"id": "cargo_version_parity", "status": "warn", "detail": "Cargo.toml absent or unsafe"}
    cargo_ver = (
        _extract_toml_key_safe(cargo_txt, "Cargo.toml", "workspace.package")
        or _extract_toml_key_safe(cargo_txt, "Cargo.toml", "package")
    )
    if not cargo_ver:
        if re.search(r"(?m)^\s*version\.workspace\s*=\s*true\b", cargo_txt):
            return {"id": "cargo_version_parity", "status": "warn", "detail": "Cargo.toml uses version.workspace = true"}
        return {"id": "cargo_version_parity", "status": "warn", "detail": "Cargo.toml version not found"}
    raw_pyproj = _read_release_text_safe(repo_root / "pyproject.toml") if pyproj_txt is _RELEASE_UNSET else pyproj_txt
    expected = _extract_toml_key_safe(raw_pyproj, "pyproject.toml", "project")
    if not expected:
        return {"id": "cargo_version_parity", "status": "ok", "detail": f"cargo={cargo_ver} (no pyproject.toml)"}
    if cargo_ver == expected:
        return {"id": "cargo_version_parity", "status": "ok", "detail": f"version={cargo_ver}"}
    return {"id": "cargo_version_parity", "status": "fail", "detail": f"Cargo.toml={cargo_ver} != pyproject={expected}"}


def _check_release_expired_leases(rig_dir: Path) -> Dict[str, str]:
    import contextlib
    from datetime import datetime, timezone
    from stigmerig.db_helpers import open_sqlite_readonly

    qpath = rig_dir / "queue.db"
    if not qpath.is_file():
        return {"id": "expired_leases", "status": "ok", "detail": "queue.db absent"}
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        with contextlib.closing(open_sqlite_readonly(qpath, rig_dir=rig_dir)) as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM tasks WHERE status='working' AND lease_until IS NOT NULL AND lease_until < ?",
                (now_iso,),
            ).fetchone()
        cnt = int(row[0]) if row else 0
    except (sqlite3.DatabaseError, OSError, ValueError) as exc:
        return {"id": "expired_leases", "status": "warn", "detail": f"queue read error: {type(exc).__name__}"}
    return {"id": "expired_leases", "status": "warn" if cnt > 0 else "ok", "detail": f"expired={cnt}"}


def _check_release_gh_auth() -> Dict[str, str]:
    import subprocess

    try:
        proc = subprocess.run(
            ["gh", "auth", "token"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired) as exc:
        return {"id": "gh_auth", "status": "warn", "detail": f"gh check unavailable: {type(exc).__name__}"}
    if proc.returncode != 0:
        return {"id": "gh_auth", "status": "warn", "detail": "gh not authenticated"}
    return {"id": "gh_auth", "status": "ok", "detail": "gh authenticated"}


def _check_release_python_compat(repo_root: Path) -> Dict[str, Any]:
    from stigmerig.pycompat import check_python_compat

    src_dir = repo_root / "src"
    target = src_dir if src_dir.is_dir() else repo_root
    res = check_python_compat(target)
    if res["ok"]:
        return {"id": "python_compat", "status": "ok", "detail": f"files={res['files_checked']} elapsed_ms={res['elapsed_ms']}"}
    first = (res.get("violations") or [{}])[0]
    return {"id": "python_compat", "status": "fail", "detail": f"{len(res['violations'])} issue(s), e.g. {first.get('path')}:{first.get('line')} ({first.get('rule')})"}


def run_doctor_release_check(rig_dir: Path, *, check_python_compat: bool = False) -> Dict[str, Any]:
    """Run fast read-only release parity checks with overlapped gh probe."""
    import concurrent.futures
    import time

    t0 = time.perf_counter()
    if not rig_dir.is_dir():
        return {
            "schema_version": "1.0",
            "ok": False,
            "mode": "release_check",
            "checks": [{"id": "rig_dir", "status": "fail", "detail": f"Missing rig dir: {rig_dir}"}],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
    repo_root = rig_dir.parent
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        gh_fut = pool.submit(_check_release_gh_auth)
        pyproj_txt = _read_release_text_safe(repo_root / "pyproject.toml")
        editable_chk = _check_release_editable_version(repo_root, pyproj_txt)
        readme_chk = _check_release_versioning_delegate(rig_dir, repo_root)
        if readme_chk is None:
            readme_chk = _check_release_readme_pin(repo_root, pyproj_txt)
        cargo_chk = _check_release_cargo_version(repo_root, pyproj_txt)
        lease_chk = _check_release_expired_leases(rig_dir)
        from stigmerig.skills_installer import check_installed_skills

        try:
            sk = check_installed_skills(repo_root)
            drift = int(sk.get("version_drift_count", 0))
            skill_chk = {"id": "skill_stamp_drift", "status": "warn" if drift > 0 else "ok", "detail": f"drift={drift}"}
        except Exception as exc:
            skill_chk = {"id": "skill_stamp_drift", "status": "warn", "detail": f"skipped: {type(exc).__name__}"}
        gh_chk = gh_fut.result()
    checks = [editable_chk, readme_chk, lease_chk, gh_chk, skill_chk, cargo_chk]
    if check_python_compat:
        checks.append(_check_release_python_compat(repo_root))
    ok = not any(c["status"] == "fail" for c in checks)
    return {
        "schema_version": "1.0",
        "ok": ok,
        "mode": "release_check",
        "checks": checks,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def format_doctor_release_check_text(result: Dict[str, Any]) -> str:
    """Render concise Cowan-friendly text summary for doctor --release-check."""
    from stigmerig.term_sanitize import sanitize_cowan_text

    status = "PASS" if result.get("ok") else "FAIL"
    lines = [f"DOCTOR RELEASE-CHECK [{status}] ({result.get('elapsed_ms', 0)}ms)"]
    for chk in result.get("checks") or ():
        lines.append(f"  [{chk['status'].upper()}] {chk['id']}: {sanitize_cowan_text(chk['detail'])}")
    return "\n".join(lines)
