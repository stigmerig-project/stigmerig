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


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
        "active_wip": 0, "pending_review": 0, "expired_leases": 0,
        "total_tokens": 0, "cost_usd": 0.0, "db_error": None,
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
            probe["active_wip"] = int(conn.execute("SELECT COUNT(*) FROM tasks WHERE status NOT IN ('done','cancelled','canceled','archived')").fetchone()[0])
            probe["pending_review"] = int(conn.execute("SELECT COUNT(*) FROM tasks WHERE status = 'review'").fetchone()[0])
            probe["expired_leases"] = int(conn.execute("SELECT COUNT(*) FROM tasks WHERE status = 'working' AND lease_until IS NOT NULL AND lease_until < ?", (now,)).fetchone()[0])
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


def _check_state_and_audit(rig_dir: Path, q_probe: Dict[str, Any]) -> Dict[str, Any]:
    """Chunk 1: queue.db / audit.db presence, WAL mode, and SHA-256 chain status."""
    from stigmerig.db_helpers import (
        _build_audit_detailed_from_snapshot,
        _is_reparse_link,
        is_audit_chain_monkeypatched,
        verify_audit_snapshot_readonly,
    )

    issues: List[Dict[str, str]] = []
    apath = rig_dir / "audit.db"
    audit_symlink_blocked = _is_reparse_link(rig_dir) or _is_reparse_link(apath)
    q_exists, a_exists = bool(q_probe["exists"]), (False if audit_symlink_blocked else apath.is_file())
    wal_ok = bool(q_probe["wal_mode"])
    from stigmerig.term_sanitize import quote_rig_dir_flag

    quoted_rig = quote_rig_dir_flag(rig_dir)
    if q_probe["symlink_blocked"]:
        issues.append({"level": "FAIL", "code": "queue_symlink_blocked", "msg": "queue.db or rig dir is a symlink/junction", "fix": f"stigmerig --rig-dir {quoted_rig} doctor"})
    elif not q_exists:
        issues.append({"level": "FAIL", "code": "missing_queue_db", "msg": "queue.db missing", "fix": f"stigmerig --rig-dir {quoted_rig} init"})

    audit_info: Dict[str, Any] = {"ok": False, "entries": 0, "merkle_root": ""}
    if audit_symlink_blocked:
        issues.append({"level": "FAIL", "code": "audit_symlink_blocked", "msg": "audit.db or rig dir is a symlink/junction", "fix": f"stigmerig --rig-dir {quoted_rig} doctor"})
    elif a_exists:
        if is_audit_chain_monkeypatched():
            from stigmerig.db import StigmeRigDB

            res = StigmeRigDB(rig_dir=rig_dir).verify_audit_chain_detailed()
        else:
            snap, chain_ok, msg = verify_audit_snapshot_readonly(rig_dir)
            res = _build_audit_detailed_from_snapshot(snap, None, chain_ok, msg)
        audit_info = {"ok": bool(res["ok"]), "entries": int(res["entries"]), "merkle_root": str(res["merkle_root"])}
        if not res["ok"]:
            msg_str = str(res["message"])
            code = "audit_symlink_blocked" if msg_str == "audit.db or rig dir is a symlink/junction" else "audit_chain_broken"
            if code == "audit_symlink_blocked":
                a_exists = False
            fix = f"stigmerig --rig-dir {quoted_rig} doctor" if code == "audit_symlink_blocked" else f"stigmerig --rig-dir {quoted_rig} audit verify --json"
            issues.append({"level": "FAIL", "code": code, "msg": msg_str, "fix": fix})
    else:
        issues.append({"level": "FAIL", "code": "missing_audit_db", "msg": "audit.db missing", "fix": f"stigmerig --rig-dir {quoted_rig} init"})

    status = "FAIL" if any(i["level"] == "FAIL" for i in issues) else ("WARN" if not wal_ok else "PASS")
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


def _check_queue_and_leases(rig_dir: Path, q_probe: Dict[str, Any]) -> Dict[str, Any]:
    """Chunk 3: active WIP, expired leases, pending review, and friction count."""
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
    status = "FAIL" if any(i["level"] == "FAIL" for i in issues) else ("WARN" if issues else "PASS")
    return {
        "status": status,
        "active_wip": active_wip,
        "pending_review": pending_review,
        "expired_leases": expired_leases,
        "friction_count": friction_count,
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


def _apply_one_doctor_fix(
    rig_dir: Path,
    action: str,
    *,
    dry_run: bool,
) -> tuple[bool, Dict[str, Any]]:
    if dry_run:
        return True, {"action": action, "status": "planned"}
    if _has_unsafe_doctor_fix_path(rig_dir):
        return False, {"action": action, "status": "skipped", "reason": "symlink_blocked"}
    try:
        if action == "enable_wal":
            from stigmerig.db import StigmeRigDB

            if not (rig_dir / "queue.db").is_file() or not (rig_dir / "audit.db").is_file():
                return False, {"action": action, "status": "skipped", "reason": "missing_db"}
            db = StigmeRigDB(rig_dir=rig_dir)
            for getter in (db.get_queue_conn, db.get_audit_conn):
                with getter() as conn:
                    conn.execute("PRAGMA journal_mode = WAL;")
            return True, {"action": action, "status": "applied"}
        if action == "init_solo_rig_json":
            from stigmerig.db_helpers import DEFAULT_RIG_JSON_TEMPLATE

            _write_rig_json_exclusive(rig_dir / "rig.json", DEFAULT_RIG_JSON_TEMPLATE)
            return True, {"action": action, "status": "applied"}
        if action == "seed_traps":
            from stigmerig.traps_engine import seed_starter_traps

            seed_starter_traps(rig_dir / "traps.json", pack="python", status="promoted")
            return True, {"action": action, "status": "applied"}
        if action == "sync_skills":
            from stigmerig.skills_installer import install_skills

            res = install_skills(rig_dir.parent, pack="all", harness="auto", scope="project", mode="sync", force=False)
            blocked_mod = (not res.get("ok", True)) or any(
                r.get("action") == "blocked_modified" for r in (res.get("results") or ())
            )
            if blocked_mod:
                return False, {"action": action, "status": "skipped", "reason": "blocked_modified"}
            return True, {"action": action, "status": "applied"}
    except (OSError, PermissionError, ValueError, RuntimeError) as exc:
        return False, {"action": action, "status": "skipped", "reason": type(exc).__name__}
    return False, {"action": action, "status": "skipped", "reason": "unknown_action"}


def _plan_doctor_fix_actions(report: Dict[str, Any], check_skills: bool) -> List[str]:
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
    planned = _plan_doctor_fix_actions(report, check_skills)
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
            "applied": [], "skipped": [],
            "before_status": before["status"], "after_status": before["status"],
        }
    planned = _plan_doctor_fix_actions(before, check_skills)
    applied: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    for action in planned:
        did_apply, rec = _apply_one_doctor_fix(rig_dir, action, dry_run=dry_run)
        (applied if did_apply else skipped).append(rec)
    after_status = before["status"] if dry_run else run_rig_doctor(rig_dir, check_skills=check_skills, strict=strict)["status"]
    failed = bool(skipped) or (not dry_run and (after_status == "critical" or (strict and after_status != "healthy")))
    return {
        "ok": not failed, "exit_code": 1 if failed else 0, "dry_run": dry_run, "blocked_reason": None,
        "applied": applied, "skipped": skipped,
        "before_status": before["status"], "after_status": after_status,
    }


def format_doctor_fix_text(result: Dict[str, Any]) -> str:
    """Render concise Cowan-bounded (<=4 line) doctor --fix summary."""
    mode = "BLOCKED" if result.get("blocked_reason") else ("DRY_RUN" if result.get("dry_run") else ("FAILED" if not result.get("ok") else "APPLIED"))
    lines = [
        f"Doctor Fix: {mode} (before={result['before_status']}, after={result['after_status']}, "
        f"applied={len(result['applied'])}, skipped={len(result['skipped'])})"
    ]
    if result.get("blocked_reason"):
        lines.append(f"  blocked_reason: {result['blocked_reason']}")
    if result.get("applied"):
        lines.append("  applied: " + ", ".join(str(a["action"]) for a in result["applied"]))
    if result.get("skipped"):
        lines.append("  skipped: " + ", ".join(f"{s['action']}({s.get('reason', 'skipped')})" for s in result["skipped"]))
    return "\n".join(lines)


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
        lease_chk = _check_release_expired_leases(rig_dir)
        from stigmerig.skills_installer import check_installed_skills

        try:
            sk = check_installed_skills(repo_root)
            drift = int(sk.get("version_drift_count", 0))
            skill_chk = {"id": "skill_stamp_drift", "status": "warn" if drift > 0 else "ok", "detail": f"drift={drift}"}
        except Exception as exc:
            skill_chk = {"id": "skill_stamp_drift", "status": "warn", "detail": f"skipped: {type(exc).__name__}"}
        gh_chk = gh_fut.result()
    checks = [editable_chk, readme_chk, lease_chk, gh_chk, skill_chk]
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
