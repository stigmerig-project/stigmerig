"""Stdio JSON-RPC 2.0 MCP server wrapping typed StigmeRig CLI tools."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import datetime
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Mapping, Optional, Sequence
import uuid

from stigmerig import __version__
from stigmerig.mcp_guard import (
    AirgapViolation,
    GuardConfig,
    evaluate_tool_access,
    load_guard_config,
    resolve_safe_repo_path,
    resolve_safe_rig_dir,
    validate_tool_access,
)
from stigmerig.safe_io import is_reparse_or_junction, read_regular_nonlink_json
from stigmerig.mcp_companion import (
    COMPANION_APP_MIME,
    COMPANION_APP_URI,
    COMPANION_TOOL_SPECS,
    dispatch_companion_tool,
    list_companion_tool_definitions,
    load_companion_html,
)
from stigmerig.mcp_tools import (
    COMPACT_TOOL_MAP,
    TOOL_SPECS,
    ToolSpec,
    build_argv,
    list_compact_tool_definitions,
    list_tool_definitions,
    resolve_compact_tool_action,
)

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2024-11-05", "2025-03-26", "2025-06-18")
VALID_SURFACES: tuple[str, ...] = ("full", "compact")
MAX_OUTPUT_BYTES: int = 65536
MAX_INPUT_BYTES: int = 1048576
_MAX_RBAC_KEYS: int = 64
_MAX_RBAC_STATS_BYTES: int = 262144
_RBAC_LOCK = threading.Lock()


def _bucket_rbac_key(table: dict[str, dict[str, int]], raw_key: str) -> str:
    if raw_key in table:
        return raw_key
    if len(table) >= _MAX_RBAC_KEYS:
        return "<other>"
    return raw_key


def _bump_rbac_counters(stats: dict[str, Any], tool_key: str, role_key: str, decision: str, reason: str) -> None:
    stats[decision] = int(stats.get(decision, 0)) + 1
    by_tool = stats.setdefault("by_tool", {})
    t_key = _bucket_rbac_key(by_tool, tool_key)
    t_row = by_tool.setdefault(t_key, {"allow": 0, "deny": 0})
    t_row[decision] = int(t_row.get(decision, 0)) + 1
    by_role = stats.setdefault("by_role", {})
    r_key = _bucket_rbac_key(by_role, role_key)
    r_row = by_role.setdefault(r_key, {"allow": 0, "deny": 0})
    r_row[decision] = int(r_row.get(decision, 0)) + 1
    by_reason = stats.setdefault("by_reason", {})
    by_reason[reason] = int(by_reason.get(reason, 0)) + 1


def _has_sentinel(rig_dir: Path, sentinel_files: Sequence[str]) -> bool:
    return any((d / name).exists() for d in (rig_dir, rig_dir.parent) for name in sentinel_files)


def _load_existing_rbac_stats(stats_path: Path) -> dict[str, Any]:
    empty: dict[str, Any] = {"schema_version": 1, "allow": 0, "deny": 0, "by_tool": {}, "by_role": {}, "by_reason": {}}
    if not stats_path.is_file():
        return empty
    try:
        if stats_path.stat().st_size > _MAX_RBAC_STATS_BYTES:
            return empty
        loaded = read_regular_nonlink_json(stats_path, max_bytes=_MAX_RBAC_STATS_BYTES)
        if isinstance(loaded, dict) and loaded.get("schema_version") == 1:
            return loaded
    except (OSError, ValueError):
        pass
    return empty


def _write_atomic_rbac_stats(stats_path: Path, rig_dir: Path, data: dict[str, Any]) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=".mcp_rbac.", suffix=".tmp", dir=str(rig_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, separators=(",", ":"))
        os.replace(tmp_name, stats_path)
    except OSError:
        Path(tmp_name).unlink(missing_ok=True)


def _validate_surface(surface: str) -> str:
    if surface not in VALID_SURFACES:
        raise ValueError(f"Invalid MCP surface {surface!r}; expected one of {VALID_SURFACES}")
    return surface


def _log_rbac_deny_worm(
    config: GuardConfig,
    target_rig: Optional[Path],
    tool_key: str,
    role_key: str,
    reason: str,
) -> None:
    """Append authoritative WORM audit_log row for RBAC denial when target_rig is initialized and safe."""
    if target_rig is None or not target_rig.is_dir():
        return
    if _has_sentinel(target_rig, config.sentinel_files):
        return
    audit_db = target_rig / "audit.db"
    if is_reparse_or_junction(target_rig) or is_reparse_or_junction(audit_db) or not audit_db.is_file():
        return
    payload = json.dumps(
        {
            "denial_id": str(uuid.uuid4()),
            "tool": tool_key,
            "role": role_key,
            "reason": reason,
        },
        separators=(",", ":"),
    )
    try:
        from stigmerig.db import StigmeRigDB

        StigmeRigDB(rig_dir=target_rig).log_audit(
            task_id="MCP-RBAC",
            action="mcp_rbac_deny",
            agent=role_key,
            verification_status="denied",
            payload=payload,
        )
    except (OSError, ValueError, FileNotFoundError):
        return


def _record_mcp_rbac_decision(
    config: GuardConfig,
    target_rig: Optional[Path],
    tool_name: str,
    role: Optional[str],
    decision: str,
    reason: str,
) -> None:
    if not config.audit_rbac:
        return
    tool_key = tool_name if (tool_name in TOOL_SPECS or tool_name in COMPANION_TOOL_SPECS) else "<unknown_tool>"
    clean_role = (role or "default").strip() or "default"
    role_key = clean_role if (clean_role == "default" or clean_role in config.role_tool_allowlists) else "<unknown_role>"
    if decision == "deny":
        _log_rbac_deny_worm(config, target_rig, tool_key, role_key, reason)
    rig_dir = target_rig if target_rig is not None else (config.root / ".stigmerig")
    if not rig_dir.is_dir() or _has_sentinel(rig_dir, config.sentinel_files):
        return
    stats_path = rig_dir / "mcp_rbac_stats.json"
    if is_reparse_or_junction(stats_path) or is_reparse_or_junction(rig_dir):
        return
    with _RBAC_LOCK:
        data = _load_existing_rbac_stats(stats_path)
        _bump_rbac_counters(data, tool_key, role_key, decision, reason)
        data["updated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        _write_atomic_rbac_stats(stats_path, rig_dir, data)


def negotiate_protocol_version(client_version: Optional[str]) -> str:
    """Echo supported MCP protocol version or return the newest supported version."""
    if isinstance(client_version, str) and client_version in SUPPORTED_PROTOCOL_VERSIONS:
        return client_version
    return SUPPORTED_PROTOCOL_VERSIONS[-1]


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _truncate_output(text: str, limit_bytes: int = MAX_OUTPUT_BYTES) -> str:
    """Bound UTF-8 output size to limit_bytes without encoding huge payloads."""
    snippet = text if len(text) <= limit_bytes else text[: limit_bytes + 1]
    encoded = snippet.encode("utf-8", errors="replace")
    if len(encoded) <= limit_bytes and len(text) <= limit_bytes:
        return text
    clipped = encoded[:limit_bytes].decode("utf-8", errors="ignore")
    return clipped + "\n... [OUTPUT TRUNCATED AT 64KB]"


def _validate_tool_paths(
    config: GuardConfig,
    spec: ToolSpec,
    arguments: Mapping[str, Any],
    base_dir: Any,
) -> None:
    """Enforce repo-relative airgap containment on all path-typed tool arguments."""
    for field in spec.path_fields:
        val = arguments.get(field)
        if val is not None:
            if not isinstance(val, str):
                raise ValueError(f"Path argument '{field}' must be a string")
            resolve_safe_repo_path(config, val, base_dir=base_dir)
    for field in spec.list_path_fields:
        val = arguments.get(field)
        if val is None:
            continue
        if not isinstance(val, (str, list, tuple)):
            raise ValueError(f"Path argument '{field}' must be a string or list of strings")
        items = [val] if isinstance(val, str) else list(val)
        for item in items:
            if not isinstance(item, str):
                raise ValueError(f"Path argument '{field}' entries must be strings")
            resolve_safe_repo_path(config, item, base_dir=base_dir)


# _INPROCESS_TOOLS is derived below from _STATELESS_INPROC_HANDLERS | _RIG_INPROC_HANDLERS.


def _format_tool_output(proc: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    """Convert subprocess output and exit code into an MCP CallToolResult."""
    stdout_text = (proc.stdout or "").strip()
    stderr_text = (proc.stderr or "").strip()
    parts = [part for part in (stdout_text, stderr_text) if part]
    body = "\n".join(parts) if parts else f"(no output; exit code {proc.returncode})"
    if proc.returncode != 0:
        body = f"Exit code {proc.returncode}\n{body}"
    return {
        "content": [{"type": "text", "text": _truncate_output(body)}],
        "isError": proc.returncode != 0,
    }


def _format_inproc_result(rc: int, body: str) -> dict[str, Any]:
    text = body.strip() or f"(no output; exit code {rc})"
    if rc != 0:
        text = f"Exit code {rc}\n{text}"
    return {"content": [{"type": "text", "text": _truncate_output(text)}], "isError": rc != 0}


def _as_str_list(val: Any) -> Optional[list[str]]:
    if val is None:
        return None
    return [val] if isinstance(val, str) else list(val)


def _open_initialized_rig(resolved_rig: Path) -> Any:
    from stigmerig.db import StigmeRigDB

    rig = StigmeRigDB(rig_dir=resolved_rig)
    missing = [n for n, p in (("queue.db", rig.queue_db_path), ("audit.db", rig.audit_db_path)) if not p.is_file()]
    if missing:
        raise FileNotFoundError(f"Uninitialized StigmeRig directory {rig.rig_dir} (missing {', '.join(missing)}); run 'stigmerig init'")
    return rig


def _inproc_nist_report(arguments: Mapping[str, Any], resolved_rig: Path) -> tuple[int, str]:
    from stigmerig.nist_report import (
        build_nist_compliance_report,
        evaluate_nist_report_assertions,
        render_nist_report_markdown,
    )

    fmt = arguments.get("format") or "json"
    if fmt not in ("json", "markdown"):
        raise ValueError("format must be 'json' or 'markdown'")
    req_controls = _as_str_list(arguments.get("require_control"))
    if req_controls is not None:
        for item in req_controls:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("--require-control must not be empty or whitespace")
    rep, rc = evaluate_nist_report_assertions(
        build_nist_compliance_report(resolved_rig),
        req_controls,
        strict=bool(arguments.get("strict", False)),
        min_entries=arguments.get("min_entries"),
    )
    body = json.dumps(rep, indent=2) if fmt == "json" else render_nist_report_markdown(rep)
    return rc, body


def _inproc_telemetry_bundle(arguments: Mapping[str, Any], resolved_rig: Path) -> tuple[int, str]:
    from types import SimpleNamespace
    from stigmerig.cli_dispatch import _build_bundle_manifest, _check_bundle_flag_conflicts, _load_safe_json_object
    from stigmerig.ui_actions import (
        _guard_rig_dir_paths,
        build_governance_bundle,
        verify_governance_bundle,
        verify_governance_bundle_manifest,
        verify_governance_bundle_pair,
    )

    vb = arguments.get("verify_bundle")
    vm = arguments.get("verify_manifest")
    mf = bool(arguments.get("manifest", False))
    min_entries = arguments.get("min_entries")
    _check_bundle_flag_conflicts(SimpleNamespace(verify_bundle=vb, verify_manifest=vm, manifest=mf, min_entries=min_entries))
    vb_path = str(resolved_rig.parent / vb) if vb is not None else None
    vm_path = str(resolved_rig.parent / vm) if vm is not None else None
    if vb_path is not None and vm_path is not None:
        b_data, b_err = _load_safe_json_object(vb_path, noun="bundle")
        m_data, m_err = _load_safe_json_object(vm_path, noun="manifest")
        res = verify_governance_bundle_pair(b_data, m_data, bundle_error=b_err, manifest_error=m_err, min_entries=min_entries)
        return (0 if res.get("verified") else 1), json.dumps(res, indent=2)
    if vb_path is not None:
        b_data, b_err = _load_safe_json_object(vb_path, noun="bundle")
        res = verify_governance_bundle(b_data, error_override=b_err, min_entries=min_entries)
        return (0 if res.get("verified") else 1), json.dumps(res, indent=2)
    if vm_path is not None:
        _guard_rig_dir_paths(resolved_rig)
        m_data, m_err = _load_safe_json_object(vm_path, noun="manifest")
        override = (m_err or "invalid_manifest_json") if (m_err is not None or m_data is None) else None
        res = verify_governance_bundle_manifest(resolved_rig, m_data, min_entries=min_entries, error_override=override)
        return (0 if res.get("verified") else 1), json.dumps(res, indent=2)
    bundle = build_governance_bundle(resolved_rig)
    out_obj = _build_bundle_manifest(bundle) if mf else bundle
    return 0, json.dumps(out_obj, indent=2)


def _inproc_audit_verify(arguments: Mapping[str, Any], rig: Any, resolved_rig: Path) -> tuple[int, str]:
    from types import SimpleNamespace
    from stigmerig.cli_dispatch import _fetch_audit_chain_detail, _load_witness_receipt, _parse_min_entries_arg
    from stigmerig.nist_report import verify_audit_witness

    min_entries = _parse_min_entries_arg(SimpleNamespace(min_entries=arguments.get("min_entries")))
    chain = _fetch_audit_chain_detail(rig, min_entries)
    witness_arg = arguments.get("witness")
    if not witness_arg:
        return (0 if chain.get("ok") else 1), json.dumps(chain, indent=2)
    wit_data, err_code = _load_witness_receipt(str(resolved_rig.parent / str(witness_arg)))
    wit_res = (
        {"ok": False, "prefix_only": False, "anchor_verified": False, "message": f"Witness load failed: {err_code}"}
        if err_code is not None or wit_data is None
        else verify_audit_witness(rig.rig_dir, wit_data)
    )
    overall_ok = bool(chain.get("ok")) and bool(wit_res.get("ok"))
    payload = {**chain, "ok": overall_ok, "chain_ok": bool(chain.get("chain_ok", chain.get("ok"))), "witness": wit_res}
    return (0 if overall_ok else 1), json.dumps(payload, indent=2)


def _inproc_telemetry(tool_name: str, arguments: Mapping[str, Any], rig: Any) -> tuple[int, str]:
    from stigmerig.telemetry import TelemetryExporter, render_friction_report

    exporter = TelemetryExporter(rig)
    if tool_name == "stigmerig_telemetry_budget":
        strict = bool(arguments.get("strict", False))
        status = exporter.evaluate_budget_status(strict=True) if strict else exporter.evaluate_budget_status()
        if status["status"] in ("halt", "error"):
            rc = 2
        elif strict and status["status"] in ("downgrade", "warn"):
            rc = 1
        else:
            rc = 0
        return rc, json.dumps(status, indent=2)
    if tool_name == "stigmerig_telemetry_otel":
        inc_gov = bool(arguments.get("include_governance", False))
        return 0, json.dumps(exporter.export_otel_genai_spans(include_governance=inc_gov), indent=2)
    if tool_name == "stigmerig_telemetry_metrics":
        return 0, json.dumps(exporter.export_metrics_json(), indent=2)
    if tool_name == "stigmerig_telemetry_friction":
        raw_limit = arguments.get("limit")
        limit = 100 if raw_limit is None else raw_limit
        return 0, render_friction_report(rig.read_friction(limit=limit), as_json=True)
    if tool_name == "stigmerig_telemetry_bands":
        return 0, json.dumps(exporter.evaluate_control_bands(), indent=2)
    raise ValueError(f"Unknown telemetry in-process tool: {tool_name}")


def _inproc_policy(tool_name: str, arguments: Mapping[str, Any], resolved_rig: Path) -> tuple[int, str]:
    if tool_name == "stigmerig_policy_check":
        from stigmerig.policy import validate_rig_policy

        res = validate_rig_policy(resolved_rig, strict=bool(arguments.get("strict", False)))
        return int(res["exit_code"]), json.dumps(res, indent=2)
    from stigmerig.policy import diff_rig_profile

    profile = arguments.get("profile")
    if not isinstance(profile, str) or profile not in ("solo", "team", "enterprise"):
        raise ValueError("profile must be one of 'solo', 'team', or 'enterprise'")
    res = diff_rig_profile(resolved_rig, profile)
    return int(res["exit_code"]), json.dumps(res, indent=2)


def _inproc_guide(arguments: Mapping[str, Any], resolved_rig: Path) -> tuple[int, str]:
    from stigmerig.guide import render_guide

    return 0, render_guide(rig_dir=resolved_rig, tier=arguments.get("tier") or "L1", topic=arguments.get("topic"), as_json=True)


def _inproc_doctor(arguments: Mapping[str, Any], resolved_rig: Path) -> tuple[int, str]:
    from stigmerig.doctor import run_rig_doctor

    strict = bool(arguments.get("strict", False))
    report = run_rig_doctor(resolved_rig, check_skills=bool(arguments.get("check_skills", False)), strict=strict)
    rc = (0 if report["status"] == "healthy" else 1) if strict else (1 if report["status"] == "critical" else 0)
    return rc, json.dumps(report, indent=2)


def _inproc_telemetry_rbac(arguments: Mapping[str, Any], resolved_rig: Path) -> tuple[int, str]:
    from stigmerig.telemetry import summarize_mcp_rbac_dir

    strict = bool(arguments.get("strict", False))
    summary = summarize_mcp_rbac_dir(resolved_rig, strict=strict)
    rc = 1 if (strict and int(summary.get("deny") or 0) > 0) else 0
    return rc, json.dumps(summary, indent=2)


def _inproc_plan_phases(arguments: Mapping[str, Any], resolved_rig: Path) -> tuple[int, str]:
    from stigmerig.plan import discover_plan_phases

    plan_arg = str(arguments["plan"])
    phases = discover_plan_phases(resolved_rig.parent / plan_arg)
    return 0, json.dumps({"ok": True, "plan": plan_arg, "phases": phases}, indent=2)


def _inproc_stateless(tool_name: str, arguments: Mapping[str, Any], resolved_rig: Path) -> tuple[int, str]:
    handler = _STATELESS_INPROC_HANDLERS.get(tool_name)
    if handler is None:
        raise ValueError(f"Unknown stateless in-process tool: {tool_name}")
    return handler(arguments, resolved_rig)


def _h_task_list(arguments: Mapping[str, Any], rig: Any, _resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    status = arguments.get("status")
    parent = arguments.get("parent")
    if status == "waiting_human":
        from stigmerig.rules import classify_wait_state

        rows = rig.list_tasks(status="blocked", parent_id=parent, active_only=False)
        tasks = [
            t for t in rows
            if classify_wait_state("blocked", [s.strip() for s in str(t.get("tags") or "").split(",") if s.strip()]) == "waiting_human"
        ]
        return 0, json.dumps(tasks, indent=2)
    return 0, json.dumps(rig.list_tasks(status=status, parent_id=parent, active_only=(status is None)), indent=2)


def _h_task_claim(arguments: Mapping[str, Any], rig: Any, _resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    tid, agent = arguments["id"], arguments["agent"]
    raw_ttl = arguments.get("ttl")
    ttl = 1800 if raw_ttl is None else raw_ttl
    if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl <= 0:
        raise ValueError("ttl must be a positive integer (> 0)")
    if not rig.claim_task(task_id=tid, agent=agent, ttl_seconds=ttl):
        from stigmerig.cli_dispatch import _claim_failure_reason

        return 1, f"[ERROR] Failed to claim task {tid}: {_claim_failure_reason(rig, tid, agent)}"
    payload: dict[str, Any] = {"ok": True, "task_id": tid, "claimed_by": agent}
    if rubric := rig.get_high_friction_rubric(rig.get_task(tid) or {}):
        payload["high_friction_rubric"] = list(rubric)
    return 0, json.dumps(payload, indent=2)


def _h_task_create(arguments: Mapping[str, Any], rig: Any, _resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    task = rig.create_task(
        task_id=arguments["id"], title=arguments["title"], parent_id=arguments.get("parent"),
        tags=arguments.get("tags"), author=arguments.get("author"),
        archetype=arguments.get("archetype") or "diff_synthesizer", priority=arguments.get("priority", 100),
    )
    return 0, json.dumps(task, indent=2)


def _h_task_get(arguments: Mapping[str, Any], rig: Any, _resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    task = rig.get_task(arguments["id"])
    if not task:
        return 1, f"[ERROR] Task {arguments['id']} not found"
    out = dict(task)
    if rubric := rig.get_high_friction_rubric(task):
        out["high_friction_rubric"] = list(rubric)
    return 0, json.dumps(out, indent=2)


def _h_task_fail(arguments: Mapping[str, Any], rig: Any, _resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    if not rig.fail_task(task_id=arguments["id"], agent=arguments["agent"], reason=arguments["reason"]):
        return 1, f"[ERROR] Failed to mark task {arguments['id']} blocked"
    if friction := arguments.get("friction"):
        rig.record_friction(arguments["id"], arguments["agent"], "fail", [friction])
    return 0, f"Task {arguments['id']} marked blocked: {arguments['reason']}"


def _h_task_cancel(arguments: Mapping[str, Any], rig: Any, _resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    tid, agent, reason = arguments["id"], arguments["agent"], arguments["reason"]
    ok, msg = rig.transition_status(task_id=tid, new_status="cancelled", agent=agent, reason=reason)
    if not ok:
        return 1, f"[ERROR] Failed to cancel task {tid}: {msg}"
    return 0, json.dumps({"ok": True, "task_id": tid, "status": msg, "action": "cancel", "reason": reason}, indent=2)


def _h_task_defer(arguments: Mapping[str, Any], rig: Any, _resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    tid, agent, reason = arguments["id"], arguments["agent"], arguments["reason"]
    ok, msg = rig.transition_status(task_id=tid, new_status="todo", agent=agent, reason=reason, extra_tag="deferred")
    if not ok:
        return 1, f"[ERROR] Failed to defer task {tid}: {msg}"
    return 0, json.dumps({"ok": True, "task_id": tid, "status": msg, "action": "defer", "reason": reason}, indent=2)


def _inproc_task_basic(tool_name: str, arguments: Mapping[str, Any], rig: Any) -> Optional[tuple[int, str]]:
    basic_names = (
        "stigmerig_task_create",
        "stigmerig_task_list",
        "stigmerig_task_get",
        "stigmerig_task_claim",
        "stigmerig_task_fail",
        "stigmerig_task_cancel",
        "stigmerig_task_defer",
    )
    if tool_name not in basic_names:
        return None
    return _RIG_INPROC_HANDLERS[tool_name](arguments, rig, rig.rig_dir, "")


def _inproc_task_review(tool_name: str, arguments: Mapping[str, Any], rig: Any, session_id: str) -> tuple[int, str]:
    from stigmerig.cli_dispatch import detect_git_diff_metrics, detect_git_touched_paths

    tid = arguments["id"]
    touched = _as_str_list(arguments.get("touched"))
    merged_touched = list(dict.fromkeys([*(touched or ()), *detect_git_touched_paths(rig.rig_dir, tid)])) or None
    evidence = _as_str_list(arguments.get("evidence"))
    check_health = bool(arguments.get("check_code_health", False))
    if tool_name == "stigmerig_task_review":
        diff_metrics = detect_git_diff_metrics(rig.rig_dir, tid)
        ok, msg = rig.submit_for_review(
            task_id=tid, agent=arguments["agent"], summary=arguments["summary"],
            verification_cmd=arguments.get("verification_cmd"), evidence_paths=evidence,
            diff_metrics=diff_metrics, touched_paths=merged_touched, check_code_health=check_health,
        )
        if not ok:
            return 1, f"[ERROR] Failed to submit task {tid} for review: {msg}"
        return 0, json.dumps({"ok": True, "task_id": tid, "message": msg}, indent=2)
    follow_ups = _as_str_list(arguments.get("follow_up"))
    fu_ids: list[str] = []
    if tool_name == "stigmerig_task_approve":
        ok, msg = rig.approve_review(
            task_id=tid, verifier=arguments["verifier"], session_id=session_id,
            evidence_paths=evidence, touched_paths=merged_touched, follow_ups=follow_ups,
            follow_up_ids_out=fu_ids, check_code_health=check_health,
        )
    else:
        ok, msg = rig.complete_task(
            task_id=tid, agent=arguments["agent"], verifier=arguments.get("verifier"),
            session_id=session_id, evidence_paths=evidence, touched_paths=merged_touched,
            follow_ups=follow_ups, follow_up_ids_out=fu_ids,
            diff_metrics=detect_git_diff_metrics(rig.rig_dir, tid), check_code_health=check_health,
        )
    if not ok:
        return 1, f"[ERROR] Failed task {tid}: {msg}"
    res: dict[str, Any] = {"ok": True, "task_id": tid, "message": msg, "next_workflow_step": rig.get_next_workflow_step(tid)}
    if fu_ids:
        res["follow_up_ids"] = fu_ids
    return 0, json.dumps(res, indent=2)


def _h_plan_advance(arguments: Mapping[str, Any], rig: Any, resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    from stigmerig.plan import advance_plan_phase

    res = advance_plan_phase(
        rig=rig, epic_id=arguments["epic"], plan_path=str(resolved_rig.parent / arguments["plan"]),
        phase_override=arguments.get("phase"), dry_run=bool(arguments.get("dry_run", False)),
        author=arguments.get("author") or "stigmerig",
    )
    return (0 if res.get("ok") else 1), json.dumps(res, indent=2)


def _h_audit_log(arguments: Mapping[str, Any], rig: Any, _resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    entry_hash = rig.log_audit(
        task_id=arguments["task"], action=arguments["action"], agent=arguments["agent"],
        verification_status=arguments["status"], payload=arguments.get("payload") or "",
    )
    return 0, f"Logged audit entry: {entry_hash}"


def _h_audit_summary(arguments: Mapping[str, Any], rig: Any, _resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    from stigmerig.cli_dispatch import _apply_summary_min_entries

    min_entries = arguments.get("min_entries")
    if min_entries is not None and (isinstance(min_entries, bool) or not isinstance(min_entries, int) or min_entries < 0):
        raise ValueError("--min-entries must be a non-negative integer (>= 0)")
    raw = rig.summarize_audit_log()
    summary = dict(raw) if isinstance(raw, dict) else {"ok": False, "error": "invalid_summary_shape"}
    summary = _apply_summary_min_entries(summary, min_entries)
    return (0 if summary.get("ok") is True else 1), json.dumps(summary, indent=2)


def _h_audit_verify(arguments: Mapping[str, Any], rig: Any, resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    return _inproc_audit_verify(arguments, rig, resolved_rig)


def _h_board_sync(_arguments: Mapping[str, Any], rig: Any, _resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    return 0, f"Board synchronized: {rig.sync_board()}"


def _inproc_misc(tool_name: str, arguments: Mapping[str, Any], rig: Any, resolved_rig: Path) -> tuple[int, str]:
    handler = _RIG_INPROC_HANDLERS.get(tool_name)
    if handler is None:
        raise ValueError(f"Unknown in-process tool: {tool_name}")
    return handler(arguments, rig, resolved_rig, "")


def _make_review_handler(name: str) -> Callable[[Mapping[str, Any], Any, Path, str], tuple[int, str]]:
    return lambda a, r, _rp, sid: _inproc_task_review(name, a, r, sid)


def _make_telem_handler(name: str) -> Callable[[Mapping[str, Any], Any, Path, str], tuple[int, str]]:
    return lambda a, r, _rp, _sid: _inproc_telemetry(name, a, r)


_STATELESS_INPROC_HANDLERS: dict[str, Callable[[Mapping[str, Any], Path], tuple[int, str]]] = {
    "stigmerig_guide": _inproc_guide,
    "stigmerig_plan_phases": _inproc_plan_phases,
    "stigmerig_doctor": _inproc_doctor,
    "stigmerig_policy_check": lambda a, rp: _inproc_policy("stigmerig_policy_check", a, rp),
    "stigmerig_policy_diff": lambda a, rp: _inproc_policy("stigmerig_policy_diff", a, rp),
    "stigmerig_nist_report": _inproc_nist_report,
    "stigmerig_telemetry_bundle": _inproc_telemetry_bundle,
    "stigmerig_telemetry_rbac": _inproc_telemetry_rbac,
}

_RIG_INPROC_HANDLERS: dict[str, Callable[[Mapping[str, Any], Any, Path, str], tuple[int, str]]] = {
    "stigmerig_plan_advance": _h_plan_advance,
    "stigmerig_task_create": _h_task_create,
    "stigmerig_task_list": _h_task_list,
    "stigmerig_task_get": _h_task_get,
    "stigmerig_task_claim": _h_task_claim,
    "stigmerig_task_review": _make_review_handler("stigmerig_task_review"),
    "stigmerig_task_approve": _make_review_handler("stigmerig_task_approve"),
    "stigmerig_task_done": _make_review_handler("stigmerig_task_done"),
    "stigmerig_task_fail": _h_task_fail,
    "stigmerig_task_cancel": _h_task_cancel,
    "stigmerig_task_defer": _h_task_defer,
    "stigmerig_audit_log": _h_audit_log,
    "stigmerig_audit_summary": _h_audit_summary,
    "stigmerig_audit_verify": _h_audit_verify,
    "stigmerig_board_sync": _h_board_sync,
    "stigmerig_telemetry_budget": _make_telem_handler("stigmerig_telemetry_budget"),
    "stigmerig_telemetry_otel": _make_telem_handler("stigmerig_telemetry_otel"),
    "stigmerig_telemetry_bands": _make_telem_handler("stigmerig_telemetry_bands"),
    "stigmerig_telemetry_metrics": _make_telem_handler("stigmerig_telemetry_metrics"),
    "stigmerig_telemetry_friction": _make_telem_handler("stigmerig_telemetry_friction"),
}

_INPROCESS_TOOLS: frozenset[str] = frozenset(_STATELESS_INPROC_HANDLERS) | frozenset(_RIG_INPROC_HANDLERS)


def _dispatch_inprocess(tool_name: str, arguments: Mapping[str, Any], resolved_rig: Path, session_id: str) -> dict[str, Any]:
    try:
        if (stateless := _STATELESS_INPROC_HANDLERS.get(tool_name)) is not None:
            return _format_inproc_result(*stateless(arguments, resolved_rig))
        rig = _open_initialized_rig(resolved_rig)
        if (handler := _RIG_INPROC_HANDLERS.get(tool_name)) is None:
            raise ValueError(f"Unknown in-process tool: {tool_name}")
        return _format_inproc_result(*handler(arguments, rig, resolved_rig, session_id))
    except Exception as exc:
        return _format_inproc_result(1, f"[ERROR] {exc}")


def _run_bounded_popen(
    argv: list[str],
    cwd: Path,
    timeout: int,
    env: dict[str, str],
) -> subprocess.CompletedProcess[str]:
    """Execute subprocess via Popen and cap buffered output bytes incrementally."""
    proc = subprocess.Popen(
        argv,
        cwd=str(cwd),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        shell=False,
        env=env,
    )
    chunks: list[bytes] = []
    collected = 0

    def _drain() -> None:
        nonlocal collected
        assert proc.stdout is not None
        while True:
            buf = proc.stdout.read(8192)
            if not buf:
                break
            keep = max(0, (MAX_OUTPUT_BYTES + 1) - collected)
            if keep > 0:
                chunks.append(buf[:keep])
                collected += min(len(buf), keep)

    reader = threading.Thread(target=_drain, daemon=True)
    reader.start()
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        reader.join(timeout=1.0)
        raise
    reader.join(timeout=2.0)
    text = b"".join(chunks).decode("utf-8", errors="replace")
    return subprocess.CompletedProcess(argv, rc, stdout=text, stderr="")


def _run_subprocess_tool(
    req_id: Any,
    argv: list[str],
    cwd: Path,
    timeout: int,
    runner: Optional[Callable[..., subprocess.CompletedProcess[str]]],
) -> dict[str, Any]:
    env = {**os.environ, "PYTHONUTF8": "1"}
    try:
        if runner is not None:
            proc = runner(
                argv, cwd=str(cwd), capture_output=True, text=True,
                encoding="utf-8", errors="replace", shell=False, timeout=timeout, env=env,
            )
        else:
            proc = _run_bounded_popen(argv, cwd, timeout, env)
    except subprocess.TimeoutExpired:
        return _jsonrpc_result(req_id, {"content": [{"type": "text", "text": f"Command timed out after {timeout}s"}], "isError": True})
    return _jsonrpc_result(req_id, _format_tool_output(proc))


def _authorize_and_build_argv(
    config: GuardConfig,
    req_id: Any,
    call_info: tuple[str, ToolSpec, str, Optional[str]],
    arguments: Mapping[str, Any],
    session_id: str,
) -> tuple[Optional[Path], Optional[list[str]], Optional[dict[str, Any]]]:
    tool_name, spec, raw_rig, role = call_info
    allowed, reason = evaluate_tool_access(config, tool_name, role=role)
    if not allowed:
        try:
            audit_rig: Optional[Path] = resolve_safe_rig_dir(config, raw_rig)
        except (AirgapViolation, KeyError, TypeError, ValueError):
            audit_rig = None
        _record_mcp_rbac_decision(config, audit_rig, tool_name, role, "deny", reason)
        try:
            validate_tool_access(config, tool_name, role=role)
        except AirgapViolation as exc:
            return None, None, _jsonrpc_error(req_id, -32001, f"Airgap violation: {exc}")
    try:
        resolved_rig = resolve_safe_rig_dir(config, raw_rig)
    except AirgapViolation as exc:
        _record_mcp_rbac_decision(config, None, tool_name, role, "deny", "rig_dir_violation")
        return None, None, _jsonrpc_error(req_id, -32001, f"Airgap violation: {exc}")
    except (KeyError, TypeError, ValueError) as exc:
        return None, None, _jsonrpc_error(req_id, -32602, str(exc))
    try:
        _validate_tool_paths(config, spec, arguments, resolved_rig.parent)
        argv = build_argv(tool_name, arguments, resolved_rig, session_id=session_id)
    except AirgapViolation as exc:
        _record_mcp_rbac_decision(config, resolved_rig, tool_name, role, "deny", "path_violation")
        return None, None, _jsonrpc_error(req_id, -32001, f"Airgap violation: {exc}")
    except (KeyError, TypeError, ValueError) as exc:
        return None, None, _jsonrpc_error(req_id, -32602, str(exc))
    _record_mcp_rbac_decision(config, resolved_rig, tool_name, role, "allow", "allowed")
    return resolved_rig, argv, None


def _resolve_compact_call(
    req_id: Any,
    tool_name: str,
    arguments: Mapping[str, Any],
) -> tuple[Optional[str], Optional[Mapping[str, Any]], Optional[dict[str, Any]]]:
    if tool_name not in COMPACT_TOOL_MAP:
        return None, None, _jsonrpc_error(req_id, -32602, f"Unknown compact tool: {tool_name}")
    extra_keys = set(arguments.keys()) - {"action", "args", "rig_dir"}
    if extra_keys:
        return None, None, _jsonrpc_error(req_id, -32602, f"Unexpected compact argument(s): {', '.join(sorted(extra_keys))}")
    try:
        target_tool = resolve_compact_tool_action(tool_name, arguments.get("action"))
    except ValueError as exc:
        return None, None, _jsonrpc_error(req_id, -32602, str(exc))
    raw_inner = arguments.get("args")
    if raw_inner is None:
        inner: dict[str, Any] = {}
    elif isinstance(raw_inner, Mapping):
        inner = dict(raw_inner)
    else:
        return None, None, _jsonrpc_error(req_id, -32602, "compact 'args' must be an object")
    if "rig_dir" in arguments and "rig_dir" not in inner:
        inner["rig_dir"] = arguments["rig_dir"]
    return target_tool, inner, None


@dataclass(frozen=True)
class _CallContext:
    """Execution parameters for a single MCP tools/call invocation."""

    session_id: str
    default_timeout: int
    runner: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None
    surface: str = "full"


def _prepare_tool_call(
    req_id: Any,
    params: Any,
    surface: str,
) -> tuple[Optional[str], Optional[Mapping[str, Any]], Optional[dict[str, Any]]]:
    if not isinstance(params, Mapping) or not isinstance(params.get("name"), str):
        return None, None, _jsonrpc_error(req_id, -32602, "tools/call requires string 'name'")
    raw_tool_name = params["name"]
    arguments = params.get("arguments")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, Mapping):
        return None, None, _jsonrpc_error(req_id, -32602, "tools/call 'arguments' must be an object")
    if surface == "compact":
        return _resolve_compact_call(req_id, raw_tool_name, arguments)
    return raw_tool_name, arguments, None


def _execute_companion_tool_call(
    req_id: Any,
    tool_name: str,
    arguments: Mapping[str, Any],
    config: GuardConfig,
) -> dict[str, Any]:
    raw_rig = arguments.get("rig_dir", ".stigmerig")
    if not isinstance(raw_rig, str):
        return _jsonrpc_error(req_id, -32602, "'rig_dir' must be a string")
    role = os.environ.get("STIGMERIG_MCP_ROLE") or None
    allowed, reason = evaluate_tool_access(config, tool_name, role=role)
    if not allowed:
        try:
            audit_rig: Optional[Path] = resolve_safe_rig_dir(config, raw_rig)
        except (AirgapViolation, KeyError, TypeError, ValueError):
            audit_rig = None
        _record_mcp_rbac_decision(config, audit_rig, tool_name, role, "deny", reason)
        return _jsonrpc_error(req_id, -32001, f"Airgap violation: {reason}")
    try:
        resolved_rig = resolve_safe_rig_dir(config, raw_rig)
    except AirgapViolation as exc:
        _record_mcp_rbac_decision(config, None, tool_name, role, "deny", "rig_dir_violation")
        return _jsonrpc_error(req_id, -32001, f"Airgap violation: {exc}")
    except (KeyError, TypeError, ValueError) as exc:
        return _jsonrpc_error(req_id, -32602, str(exc))
    _record_mcp_rbac_decision(config, resolved_rig, tool_name, role, "allow", "allowed")
    try:
        rc, text = dispatch_companion_tool(tool_name, arguments, resolved_rig)
    except PermissionError as exc:
        _record_mcp_rbac_decision(config, resolved_rig, tool_name, role, "deny", "sentinel_violation")
        return _jsonrpc_error(req_id, -32001, f"Airgap violation: {exc}")
    except (ValueError, OSError) as exc:
        return _jsonrpc_result(req_id, _format_inproc_result(1, f"[ERROR] {exc}"))
    return _jsonrpc_result(req_id, _format_inproc_result(rc, text))


def _execute_tool_call(
    req_id: Any,
    params: Any,
    config: GuardConfig,
    ctx: _CallContext,
) -> dict[str, Any]:
    """Validate, contain, and run a single typed MCP tools/call request."""
    _validate_surface(ctx.surface)
    tool_name, arguments, prep_err = _prepare_tool_call(req_id, params, ctx.surface)
    if prep_err is not None or tool_name is None or arguments is None:
        return prep_err or _jsonrpc_error(req_id, -32602, "Invalid tool call")

    if tool_name in COMPANION_TOOL_SPECS:
        return _execute_companion_tool_call(req_id, tool_name, arguments, config)

    spec = TOOL_SPECS.get(tool_name)
    if spec is None:
        return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")

    raw_rig = arguments.get("rig_dir", ".stigmerig")
    if not isinstance(raw_rig, str):
        return _jsonrpc_error(req_id, -32602, "'rig_dir' must be a string")

    role = os.environ.get("STIGMERIG_MCP_ROLE") or None
    resolved_rig, argv, err = _authorize_and_build_argv(
        config, req_id, (tool_name, spec, raw_rig, role), arguments, ctx.session_id
    )
    if err is not None or resolved_rig is None or argv is None:
        return err or _jsonrpc_error(req_id, -32602, "Authorization failed")
    if ctx.runner is None and tool_name in _INPROCESS_TOOLS:
        return _jsonrpc_result(req_id, _dispatch_inprocess(tool_name, arguments, resolved_rig, ctx.session_id))
    return _run_subprocess_tool(req_id, argv, resolved_rig.parent, max(ctx.default_timeout, spec.timeout_sec), ctx.runner)


def _handle_tools_list(req_id: Any, config: GuardConfig, surface: str) -> dict[str, Any]:
    """Return MCP tools/list entries filtered by active role and surface."""
    role = os.environ.get("STIGMERIG_MCP_ROLE") or None

    def _is_allowed(name: str) -> bool:
        return evaluate_tool_access(config, name, role=role)[0]

    if surface == "compact":
        tools = list_compact_tool_definitions(allowed_predicate=_is_allowed)
    else:
        tools = [t for t in list_tool_definitions() if _is_allowed(t["name"])]
        tools.extend(list_companion_tool_definitions(allowed_predicate=_is_allowed))
    return _jsonrpc_result(req_id, {"tools": tools})


def _handle_resources_list(req_id: Any) -> dict[str, Any]:
    return _jsonrpc_result(
        req_id,
        {
            "resources": [
                {
                    "uri": COMPANION_APP_URI,
                    "name": "StigmeRig Companion",
                    "description": "Offline SEP-1865 StigmeRig side-pane companion UI.",
                    "mimeType": COMPANION_APP_MIME,
                }
            ]
        },
    )


def _handle_resources_read(req_id: Any, params: Any) -> dict[str, Any]:
    uri = params.get("uri") if isinstance(params, Mapping) else None
    if uri != COMPANION_APP_URI:
        return _jsonrpc_error(req_id, -32002, f"Resource not found: {uri}")
    try:
        html = load_companion_html()
    except FileNotFoundError as exc:
        return _jsonrpc_error(req_id, -32603, str(exc))
    return _jsonrpc_result(
        req_id,
        {"contents": [{"uri": COMPANION_APP_URI, "mimeType": COMPANION_APP_MIME, "text": html}]},
    )


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid JSON constant: {token}")


def _is_valid_req_id(req_id: Any) -> bool:
    return isinstance(req_id, str) or (isinstance(req_id, int) and not isinstance(req_id, bool))


def handle_jsonrpc_message(
    raw_line: str,
    config: GuardConfig,
    *,
    session_id: str,
    default_timeout: int = 30,
    runner: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None,
    surface: str = "full",
) -> Optional[dict[str, Any]]:
    """Parse and dispatch one JSON-RPC 2.0 request line; return None for notifications."""
    _validate_surface(surface)
    try:
        msg = json.loads(raw_line, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        return _jsonrpc_error(None, -32700, f"Parse error: {exc}")
    except RecursionError:
        return _jsonrpc_error(None, -32600, "JSON nesting depth exceeded")

    if not isinstance(msg, Mapping) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request")

    method = msg["method"]
    if "id" not in msg:
        return None
    req_id = msg["id"]
    if not _is_valid_req_id(req_id):
        return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request id")

    if method == "initialize":
        params = msg.get("params")
        client_ver = params.get("protocolVersion") if isinstance(params, Mapping) else None
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": negotiate_protocol_version(client_ver),
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": {"name": "stigmerig", "version": __version__},
            },
        )
    if method == "ping":
        return _jsonrpc_result(req_id, {})
    if method == "resources/list":
        return _handle_resources_list(req_id)
    if method == "resources/read":
        return _handle_resources_read(req_id, msg.get("params"))
    if method == "tools/list":
        return _handle_tools_list(req_id, config, surface)
    if method == "tools/call":
        ctx = _CallContext(
            session_id=session_id,
            default_timeout=default_timeout,
            runner=runner,
            surface=surface,
        )
        return _execute_tool_call(req_id, msg.get("params"), config, ctx)
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def _drain_oversized_line(in_stream: Any, max_bytes: int, newline: Any) -> None:
    while True:
        chunk = in_stream.readline(max_bytes)
        if not chunk or chunk.endswith(newline):
            break


def _read_bounded_line(in_stream: Any, max_bytes: int = MAX_INPUT_BYTES) -> tuple[str, bool]:
    """Read one stdio line up to max_bytes, draining oversized lines to newline or EOF."""
    raw = in_stream.readline(max_bytes + 1)
    if raw == "" or raw == b"":
        return "", False
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > max_bytes:
            if not raw.endswith(b"\n"):
                _drain_oversized_line(in_stream, max_bytes, b"\n")
            return "", True
        return raw.decode("utf-8"), False
    if len(raw) <= max_bytes:
        return raw, False
    if not raw.endswith("\n"):
        _drain_oversized_line(in_stream, max_bytes, "\n")
    return "", True


def _write_jsonrpc(out_stream: Any, payload: Mapping[str, Any]) -> None:
    out_stream.write(json.dumps(payload, separators=(",", ":")) + "\n")
    out_stream.flush()


def run_stdio_server(
    config: GuardConfig,
    *,
    default_timeout: int = 30,
    surface: str = "full",
    stdin: Any = None,
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    """Run line-delimited JSON-RPC 2.0 MCP loop over stdio until EOF."""
    _validate_surface(surface)
    in_stream = getattr(sys.stdin, "buffer", sys.stdin) if stdin is None else stdin
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr

    if stdout is None and hasattr(out_stream, "reconfigure"):
        out_stream.reconfigure(encoding="utf-8")

    session_id = f"mcp-{uuid.uuid4().hex[:12]}"
    while True:
        try:
            raw_line, oversized = _read_bounded_line(in_stream)
        except UnicodeDecodeError:
            _write_jsonrpc(out_stream, _jsonrpc_error(None, -32700, "Invalid UTF-8 encoding"))
            continue
        if oversized:
            _write_jsonrpc(out_stream, _jsonrpc_error(None, -32600, "Request exceeds maximum line size"))
            continue
        if raw_line == "":
            break
        if not raw_line.strip():
            continue
        try:
            response = handle_jsonrpc_message(
                raw_line,
                config,
                session_id=session_id,
                default_timeout=default_timeout,
                surface=surface,
            )
        except Exception as exc:  # pragma: no cover - defensive loop guard
            print(f"[stigmerig-mcp] Internal error: {exc}", file=err_stream, flush=True)
            continue
        if response is not None:
            _write_jsonrpc(out_stream, response)
    return 0


def run_mcp_command(args: argparse.Namespace) -> int:
    """Entry point invoked by `stigmerig mcp` CLI subcommand."""
    root = getattr(args, "root", ".")
    allow_rigs = getattr(args, "allow_rig", None) or ()
    timeout = int(getattr(args, "timeout", 30))
    surface = _validate_surface(str(getattr(args, "surface", "full")))
    if timeout <= 0:
        raise ValueError("--timeout must be a positive integer")
    config = load_guard_config(root, allow_rigs=allow_rigs)
    return run_stdio_server(config, default_timeout=timeout, surface=surface)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Standalone CLI entry point for `python -m stigmerig.mcp_server`."""
    parser = argparse.ArgumentParser(prog="stigmerig-mcp", description="StigmeRig stdio MCP server")
    parser.add_argument("--root", default=".", help="Containment root directory")
    parser.add_argument("--allow-rig", action="append", default=None, help="Repeatable allowed relative rig_dir")
    parser.add_argument("--timeout", type=int, default=30, help="Default subprocess timeout in seconds")
    parser.add_argument("--surface", choices=VALID_SURFACES, default="full", help="Tool exposure surface (full or compact 4-router)")
    args = parser.parse_args(argv)
    return run_mcp_command(args)


if __name__ == "__main__":
    raise SystemExit(main())
