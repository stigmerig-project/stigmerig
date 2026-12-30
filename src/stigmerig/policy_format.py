"""Pure Layer-0 text/Cowan policy formatters and starter team RBAC roles."""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Optional

from stigmerig.term_sanitize import sanitize_cowan_text

_STARTER_TEAM_ROLES: Dict[str, List[str]] = {
    "observer": [
        "stigmerig_task_get", "stigmerig_task_list", "stigmerig_needs_you",
        "stigmerig_press", "stigmerig_audit_summary", "stigmerig_audit_verify",
        "stigmerig_policy_check", "stigmerig_doctor",
    ],
    "builder": [
        "stigmerig_task_get", "stigmerig_task_list", "stigmerig_task_claim",
        "stigmerig_task_review", "stigmerig_task_fail", "stigmerig_traps_scan",
        "stigmerig_health_diff", "stigmerig_secrets_scan", "stigmerig_pushback_check",
        "stigmerig_escalation_check",
    ],
    "verifier": [
        "stigmerig_task_get", "stigmerig_task_list", "stigmerig_task_approve",
        "stigmerig_task_done", "stigmerig_audit_summary", "stigmerig_audit_verify",
        "stigmerig_traps_scan", "stigmerig_traps_verify_receipt",
        "stigmerig_health_diff", "stigmerig_secrets_scan", "stigmerig_nist_report",
    ],
    "operator": [
        "open_stigmerig_companion", "companion_state", "companion_resolve",
        "companion_get_context", "companion_press", "stigmerig_resources_read",
        "stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get",
        "stigmerig_doctor", "stigmerig_press", "stigmerig_audit_verify",
    ],
}


def _clean_policy_line(text: Any) -> str:
    return sanitize_cowan_text(text)


def _format_issue_line(item: Mapping[str, Any], *, sanitize: bool = False, extra: str = "") -> str:
    raw = f"[{item['level']}] {item['code']} ({item['field']}): {item['message']}{extra}"
    return f"  {_clean_policy_line(raw) if sanitize else raw}"


def _policy_fix_hint(
    result: Mapping[str, Any],
    explain_fn: Optional[Callable[[str], Mapping[str, Any]]] = None,
) -> str:
    issues = list(result.get("issues") or ())
    if explain_fn is not None and issues and isinstance(issues[0], Mapping) and issues[0].get("code"):
        exp = explain_fn(str(issues[0]["code"]))
        if exp.get("ok") and exp.get("fix_command"):
            return str(exp["fix_command"])
    return "stigmerig policy explain --list"


def format_policy_simulate_text(result: Mapping[str, Any]) -> str:
    """Render concise Cowan-bounded (<=4 line) policy simulate verdict."""
    verdict = "ALLOW" if result.get("allowed") else "DENY"
    lines = [f"Policy Simulate: {verdict} (layer={result['deciding_layer']}, reason={result['reason_code']}, exit={result['exit_code']})"]
    layers = result.get("layers") or {}
    for key in ("rbac", "airgap", "escalation"):
        if key in layers:
            info = layers[key]
            lines.append(f"  {key}: {info['status']} ({info['reason_code']})")
    return "\n".join(lines)


def format_policy_explain_list_text(result: Mapping[str, Any]) -> str:
    """Render concise alphabetical catalog of policy issue codes."""
    lines = [f"Policy Codes ({result.get('count', 0)}):"]
    for item in result.get("codes") or ():
        lines.append(f"  [{item['severity']}] {item['code']}: {item['title']}")
    return "\n".join(lines)


def format_policy_explain_text(result: Mapping[str, Any]) -> str:
    """Render concise plain-text policy issue explanation."""
    if not result.get("ok"):
        return "Policy Explain: UNKNOWN (exit=1) — run 'stigmerig policy explain --list' to view all codes."
    return f"[{result['severity']}] {result['code']}: {result['title']}\n  {result['explanation']}\n  Fix: {result['fix_command']}"


def format_policy_blocked_cowan(
    result: Mapping[str, Any],
    *,
    explain_fn: Optional[Callable[[str], Mapping[str, Any]]] = None,
) -> str:
    """Render Cowan-capped (<=4 lines) blocked policy summary with one copyable fix command."""
    s = result.get("summary") or {}
    lines = [f"Policy Check: {_clean_policy_line(result['status'])} (exit={result['exit_code']}, fail={s.get('fail_count', 0)}, warn={s.get('warn_count', 0)})"]
    issues = list(result.get("issues") or ())
    if issues:
        extra = f" (+{len(issues) - 1} more)" if len(issues) > 1 else ""
        lines.append(_format_issue_line(issues[0], sanitize=True, extra=extra))
    if result.get("status") != "PASS" or int(result.get("exit_code") or 0) != 0:
        lines.append(f"  Fix: {_policy_fix_hint(result, explain_fn)}")
    return "\n".join(lines[:4])


def format_policy_text(
    result: Mapping[str, Any],
    *,
    explain_fn: Optional[Callable[[str], Mapping[str, Any]]] = None,
) -> str:
    """Render concise plain-text policy validation summary."""
    s = result.get("summary") or {}
    lines = [f"Policy Check: {result['status']} (exit={result['exit_code']}, fail={s.get('fail_count', 0)}, warn={s.get('warn_count', 0)})"]
    for item in result.get("issues") or ():
        lines.append(_format_issue_line(item))
    if result.get("status") != "PASS" or int(result.get("exit_code") or 0) != 0:
        lines.append(f"  Fix: {_policy_fix_hint(result, explain_fn)}")
    return "\n".join(lines)


def format_policy_diff_text(result: Mapping[str, Any]) -> str:
    """Render concise plain-text profile upgrade diff preview."""
    if not result.get("ok"):
        return f"Policy Diff: FAIL ({result.get('error', 'invalid_rig_json')}, exit={result.get('exit_code', 2)})"
    lines = [f"Policy Diff: {result['current_profile_guess']} -> {result['target_profile']} (add={len(result['additions'])}, change={len(result['changes'])}, issues={len(result['policy_warnings_after'])})"]
    for k, v in (result.get("additions") or {}).items():
        lines.append(f"  + {k}: {json.dumps(v)}")
    for k, ch in (result.get("changes") or {}).items():
        lines.append(f"  ~ {k}: {ch.get('from')} -> {ch.get('to')}")
    for item in result.get("policy_warnings_after") or ():
        lines.append(_format_issue_line(item))
    return "\n".join(lines)


def format_policy_apply_text(result: Mapping[str, Any]) -> str:
    """Render concise plain-text policy apply summary."""
    if not result.get("ok"):
        tag = "ROLLED_BACK" if result.get("rolled_back") else "FAIL"
        return f"Policy Apply: {tag} ({result.get('error', 'preflight_policy_failed')}, exit={result.get('exit_code', 1)})"
    state = "DRY_RUN" if result.get("dry_run") else "APPLIED"
    bak = "yes" if result.get("backup_written") else "no"
    return f"Policy Apply: {state} ({result['current_profile_guess']} -> {result['target_profile']}, add={len(result['additions'])}, change={len(result['changes'])}, backup={bak})"


def format_policy_migrate_text(result: Mapping[str, Any]) -> str:
    """Render concise Cowan-bounded (<=4 line) policy migrate summary."""
    if not result.get("ok"):
        reason = result.get("error") or ("rolled_back" if result.get("rolled_back") else "policy_failed")
        return f"Policy Migrate: FAIL ({reason}, exit={result.get('exit_code', 2)})"
    return "\n".join(result.get("cowan_summary") or ())


def _format_policy_tier_text(result: Mapping[str, Any]) -> str:
    """Render concise Cowan-bounded (<= 4 line) policy tier verdict."""
    if not result.get("ok"):
        return f"Policy Tier: FAIL ({result.get('error', 'policy_tier_failed')}, exit={result.get('exit_code', 1)})"
    mode = "dry-run" if result.get("dry_run") else "applied"
    lines = [
        f"Policy Tier: {result.get('target_tier')} ({mode}, db_migration=False, worm_intact={result.get('worm_triggers_intact')})",
    ]
    if result.get("backup_written"):
        lines.append("Backup: rig.json.bak written")
    return "\n".join(lines)


__all__ = [
    "_STARTER_TEAM_ROLES",
    "_clean_policy_line",
    "_format_policy_tier_text",
    "_policy_fix_hint",
    "format_policy_apply_text",
    "format_policy_blocked_cowan",
    "format_policy_diff_text",
    "format_policy_explain_list_text",
    "format_policy_explain_text",
    "format_policy_migrate_text",
    "format_policy_simulate_text",
    "format_policy_text",
]
