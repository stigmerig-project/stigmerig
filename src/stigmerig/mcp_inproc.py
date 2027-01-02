"""Layer-2 in-process MCP tool handlers covering all 36 core tools."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import threading
from types import SimpleNamespace
from typing import Any, Callable, Mapping, Optional

_STDIO_CAPTURE_LOCK = threading.Lock()


def _as_str_list(val: Any) -> Optional[list[str]]:
    if val is None:
        return None
    if isinstance(val, str):
        return [val]
    if isinstance(val, list) and all(isinstance(item, str) for item in val):
        return list(val)
    raise ValueError("Expected list of strings")


def _capture_cli_call(fn: Callable[[], int]) -> tuple[int, str]:
    """Run a CLI handler in-process under a lock, capturing stdout and stderr."""
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with _STDIO_CAPTURE_LOCK, contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = int(fn())
    out_text = out_buf.getvalue().strip()
    err_text = err_buf.getvalue().strip()
    body = out_text if out_text else err_text
    if rc != 0 and err_text and out_text:
        body = f"{out_text}\n{err_text}"
    return rc, body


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
    action = str(arguments.get("action") or "")
    if action.strip().lower().startswith("hook_"):
        return 1, "Error: reserved audit action prefix 'hook_' cannot be logged manually"
    entry_hash = rig.log_audit(
        task_id=arguments["task"], action=action, agent=arguments["agent"],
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


# --- 8 Native In-Process Handlers replacing legacy subprocess spawns ---

def _n_escalation_check(arguments: Mapping[str, Any], rig: Any, _resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    from stigmerig.cli_dispatch import _run_escalation_read

    ns = SimpleNamespace(
        subcommand="check", scope=arguments["scope"],
        decision_class=arguments.get("decision_class"),
        tags=arguments.get("tags"), fan_in=int(arguments.get("fan_in", 1)), json=True,
    )
    return _capture_cli_call(lambda: _run_escalation_read(ns, rig))


def _n_health_diff(arguments: Mapping[str, Any], _rig: Any, resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    from stigmerig.health import run_health_command

    ns = SimpleNamespace(
        subcommand="diff", rig_dir=str(resolved_rig),
        base=arguments.get("base") or "HEAD", target=arguments.get("target") or "WORKTREE",
        json=True, max_loc=60, max_cc=15, max_params=6, min_clone_stmts=12,
        include_tests=False, root=str(resolved_rig.parent),
    )
    return _capture_cli_call(lambda: run_health_command(ns))


def _n_needs_you(arguments: Mapping[str, Any], rig: Any, _resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    from stigmerig.cli_dispatch import _run_task_list

    ns = SimpleNamespace(
        status=arguments.get("status") or "waiting_human",
        parent=arguments.get("parent"), team=None, include_archived=False,
        allow_personal=False, json=True, compact=False,
    )
    return _capture_cli_call(lambda: _run_task_list(ns, rig))


def _resolve_press_allow_personal(arguments: Mapping[str, Any], role: Optional[str]) -> bool:
    raw = arguments.get("allow_personal")
    if raw is not None and not isinstance(raw, bool):
        raise ValueError("allow_personal must be boolean")
    allow_personal = raw is True
    effective_role = (role or "").strip()
    if allow_personal and effective_role != "admin":
        from stigmerig.mcp_guard import McpPermissionError

        raise McpPermissionError(
            "allow_personal requires admin role and explicit allow_personal=True",
            code="personal_airgap_denied",
        )
    return allow_personal


def _validate_press_federated_rigs(
    rigs_arg: Optional[list[str]],
    federated: bool,
    resolved_rig: Path,
) -> list[Path]:
    from stigmerig.ui_federation import validate_federate_rig_dir

    if not federated and not rigs_arg:
        return []
    targets = rigs_arg if rigs_arg else [str(resolved_rig)]
    validated: list[Path] = []
    for raw in targets:
        cand = Path(raw)
        if not cand.is_absolute():
            rel_cand = resolved_rig.parent / cand
            if rel_cand.exists() or not cand.exists():
                cand = rel_cand
        validated.append(validate_federate_rig_dir(cand, primary_rig=resolved_rig))
    return validated


def _n_press(
    arguments: Mapping[str, Any],
    rig: Any,
    resolved_rig: Path,
    _session_id: str,
    *,
    role: Optional[str] = None,
    config: Optional[Any] = None,
) -> tuple[int, str]:
    from stigmerig.cli_dispatch import _run_press_command

    if config is not None:
        _guard_inproc_arg_paths(arguments, resolved_rig, config)
    allow_personal = _resolve_press_allow_personal(arguments, role)
    raw_fed = arguments.get("federated")
    if raw_fed is not None and not isinstance(raw_fed, bool):
        raise ValueError("federated must be boolean")
    rigs_arg = _as_str_list(arguments.get("rigs"))
    is_federated = bool(raw_fed) or bool(rigs_arg)
    validated_rigs = _validate_press_federated_rigs(rigs_arg, is_federated, resolved_rig)
    fmt = arguments.get("format") or "json"
    ns = SimpleNamespace(
        scope=arguments.get("scope") or "rig",
        id=arguments.get("id"),
        format=fmt,
        json=(fmt == "json"),
        output=None,
        federated=is_federated,
        rigs=rigs_arg,
        federate_rigs=[str(p) for p in validated_rigs] if is_federated else None,
        allow_personal=allow_personal,
    )
    return _capture_cli_call(lambda: _run_press_command(ns, rig))


def _n_pushback_check(arguments: Mapping[str, Any], rig: Any, _resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    from stigmerig.cli_dispatch import _run_pushback_command

    ns = SimpleNamespace(
        subcommand="check", paths=_as_str_list(arguments.get("paths")) or [],
        task=arguments.get("task"), new_subsystem=bool(arguments.get("new_subsystem", False)),
        json=True, strict=False,
    )
    return _capture_cli_call(lambda: _run_pushback_command(ns, rig))


def _n_secrets_scan(arguments: Mapping[str, Any], _rig: Any, resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    from stigmerig.leaks import run_secrets_command

    ns = SimpleNamespace(
        subcommand="scan", rig_dir=str(resolved_rig),
        staged=bool(arguments.get("staged", False)),
        paths=_as_str_list(arguments.get("paths")),
        git_history=arguments.get("git_history"), json=True,
    )
    return _capture_cli_call(lambda: run_secrets_command(ns))


def _n_traps_scan(arguments: Mapping[str, Any], _rig: Any, resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    from stigmerig.traps_cli import _run_scan_cli

    reg_arg = arguments.get("registry")
    reg_path = (resolved_rig.parent / str(reg_arg)) if reg_arg else (resolved_rig / "traps.json")
    ns = SimpleNamespace(
        paths=[str(resolved_rig.parent)], registry=str(reg_path),
        include_candidates=bool(arguments.get("include_candidates", False)),
        baseline=(str(resolved_rig.parent / str(arguments["baseline"])) if arguments.get("baseline") else None),
        write_baseline=None, staged=False, full=False, json=True,
    )
    return _capture_cli_call(lambda: _run_scan_cli(ns, resolved_rig, reg_path))


def _n_traps_verify_receipt(arguments: Mapping[str, Any], _rig: Any, resolved_rig: Path, _session_id: str) -> tuple[int, str]:
    from stigmerig.traps_cli import _run_verify_receipt_cli

    ns = SimpleNamespace(
        file=str(resolved_rig.parent / str(arguments["file"])),
        rig_dir=str(resolved_rig), json=True,
    )
    return _capture_cli_call(lambda: _run_verify_receipt_cli(ns))


def _make_review_handler(name: str) -> Callable[[Mapping[str, Any], Any, Path, str], tuple[int, str]]:
    return lambda a, r, _rp, sid: _inproc_task_review(name, a, r, sid)


def _make_telem_handler(name: str) -> Callable[[Mapping[str, Any], Any, Path, str], tuple[int, str]]:
    return lambda a, r, _rp, _sid: _inproc_telemetry(name, a, r)


_ACTOR_FIELDS_BY_TOOL: dict[str, tuple[str, ...]] = {
    "stigmerig_task_create": ("author",),
    "stigmerig_task_claim": ("agent",),
    "stigmerig_task_review": ("agent",),
    "stigmerig_task_approve": ("verifier",),
    "stigmerig_task_done": ("agent", "verifier"),
    "stigmerig_task_fail": ("agent",),
    "stigmerig_task_cancel": ("agent",),
    "stigmerig_task_defer": ("agent",),
    "stigmerig_audit_log": ("agent",),
    "stigmerig_plan_advance": ("author",),
}
_PATH_ARG_KEYS: frozenset[str] = frozenset({
    "plan", "witness", "verify_bundle", "verify_manifest", "registry", "baseline", "file",
})
_LIST_PATH_ARG_KEYS: frozenset[str] = frozenset({"evidence", "touched", "paths", "rigs"})


def _guard_inproc_arg_paths(arguments: Mapping[str, Any], resolved_rig: Path, config: Optional[Any]) -> None:
    if config is None:
        return
    from stigmerig.mcp_guard import resolve_safe_repo_path

    base_dir = resolved_rig.parent
    for key in _PATH_ARG_KEYS:
        val = arguments.get(key)
        if isinstance(val, str):
            resolve_safe_repo_path(config, val, base_dir=base_dir)
    for key in _LIST_PATH_ARG_KEYS:
        val = arguments.get(key)
        if isinstance(val, str):
            resolve_safe_repo_path(config, val, base_dir=base_dir)
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str):
                    resolve_safe_repo_path(config, item, base_dir=base_dir)


def _apply_bound_actor_fields(
    bound: dict[str, Any],
    fields: tuple[str, ...],
    env_actor: str,
    role: Optional[str],
    session_id: str,
) -> str:
    from stigmerig.mcp_guard import McpPermissionError

    if env_actor:
        for fld in fields:
            submitted = bound.get(fld)
            if isinstance(submitted, str) and submitted.strip() and submitted.strip() != env_actor:
                raise McpPermissionError(
                    f"Actor '{submitted}' does not match STIGMERIG_MCP_ACTOR '{env_actor}'",
                    code="actor_mismatch",
                )
            bound[fld] = env_actor
        return env_actor
    clean_role = (role or "readonly").strip() or "readonly"
    syn_actor = f"mcp:{clean_role}:{session_id}"
    for fld in fields:
        bound[fld] = syn_actor
    return syn_actor


def _enforce_inproc_anti_self_approval(rig: Any, task_id: Any, effective_verifier: str) -> None:
    if rig is None or not task_id:
        return
    task = rig.get_task(task_id)
    if not task:
        return
    from stigmerig.db_helpers import _extract_agent_principal
    from stigmerig.mcp_guard import McpPermissionError

    v_prin = _extract_agent_principal(effective_verifier)
    for owner_key in ("author", "claimed_by"):
        owner = str(task.get(owner_key) or "").strip()
        if owner and (owner.casefold() == effective_verifier.casefold() or (v_prin and _extract_agent_principal(owner) == v_prin)):
            raise McpPermissionError(
                f"Self-approval denied for '{effective_verifier}' on task '{task_id}'",
                code="self_approval_denied",
            )


def _bind_inproc_actor(
    tool_name: str,
    arguments: Mapping[str, Any],
    rig: Any,
    session_id: str,
    *,
    config: Optional[Any],
    role: Optional[str],
) -> Mapping[str, Any]:
    import os

    fields = _ACTOR_FIELDS_BY_TOOL.get(tool_name)
    if not fields:
        return arguments
    env_actor = (os.environ.get("STIGMERIG_MCP_ACTOR") or "").strip()
    if not env_actor and config is None and role is None:
        return arguments
    bound = dict(arguments)
    effective_verifier = _apply_bound_actor_fields(bound, fields, env_actor, role, session_id)
    if tool_name in ("stigmerig_task_approve", "stigmerig_task_done"):
        _enforce_inproc_anti_self_approval(rig, bound.get("id"), effective_verifier)
    return bound


def _wrap_rig_handler(
    tool_name: str,
    fn: Callable[..., tuple[int, str]],
) -> Callable[..., tuple[int, str]]:
    def _wrapped(
        arguments: Mapping[str, Any],
        rig: Any,
        resolved_rig: Path,
        session_id: str,
        *,
        config: Optional[Any] = None,
        role: Optional[str] = None,
    ) -> tuple[int, str]:
        _guard_inproc_arg_paths(arguments, resolved_rig, config)
        bound = _bind_inproc_actor(tool_name, arguments, rig, session_id, config=config, role=role)
        if tool_name == "stigmerig_press":
            return fn(bound, rig, resolved_rig, session_id, role=role, config=config)
        return fn(bound, rig, resolved_rig, session_id)

    return _wrapped


def _wrap_stateless_handler(
    fn: Callable[[Mapping[str, Any], Path], tuple[int, str]],
) -> Callable[..., tuple[int, str]]:
    def _wrapped(
        arguments: Mapping[str, Any],
        resolved_rig: Path,
        *,
        config: Optional[Any] = None,
        role: Optional[str] = None,
    ) -> tuple[int, str]:
        _ = role
        _guard_inproc_arg_paths(arguments, resolved_rig, config)
        return fn(arguments, resolved_rig)

    return _wrapped


_STATELESS_INPROC_HANDLERS: dict[str, Callable[..., tuple[int, str]]] = {
    name: _wrap_stateless_handler(fn)
    for name, fn in {
        "stigmerig_guide": _inproc_guide,
        "stigmerig_plan_phases": _inproc_plan_phases,
        "stigmerig_doctor": _inproc_doctor,
        "stigmerig_policy_check": lambda a, rp: _inproc_policy("stigmerig_policy_check", a, rp),
        "stigmerig_policy_diff": lambda a, rp: _inproc_policy("stigmerig_policy_diff", a, rp),
        "stigmerig_nist_report": _inproc_nist_report,
        "stigmerig_telemetry_bundle": _inproc_telemetry_bundle,
        "stigmerig_telemetry_rbac": _inproc_telemetry_rbac,
    }.items()
}

_RIG_INPROC_HANDLERS: dict[str, Callable[..., tuple[int, str]]] = {
    name: _wrap_rig_handler(name, fn)
    for name, fn in {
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
    }.items()
}

_NATIVE_INPROC_HANDLERS: dict[str, Callable[..., tuple[int, str]]] = {
    name: _wrap_rig_handler(name, fn)
    for name, fn in {
        "stigmerig_escalation_check": _n_escalation_check,
        "stigmerig_health_diff": _n_health_diff,
        "stigmerig_needs_you": _n_needs_you,
        "stigmerig_press": _n_press,
        "stigmerig_pushback_check": _n_pushback_check,
        "stigmerig_secrets_scan": _n_secrets_scan,
        "stigmerig_traps_scan": _n_traps_scan,
        "stigmerig_traps_verify_receipt": _n_traps_verify_receipt,
    }.items()
}

_NATIVE_NEEDS_RIG: frozenset[str] = frozenset({
    "stigmerig_escalation_check",
    "stigmerig_needs_you",
    "stigmerig_press",
    "stigmerig_pushback_check",
})


def _inproc_stateless(tool_name: str, arguments: Mapping[str, Any], resolved_rig: Path) -> tuple[int, str]:
    handler = _STATELESS_INPROC_HANDLERS.get(tool_name)
    if handler is None:
        raise ValueError(f"Unknown stateless in-process tool: {tool_name}")
    return handler(arguments, resolved_rig)


def _inproc_task_basic(tool_name: str, arguments: Mapping[str, Any], rig: Any) -> Optional[tuple[int, str]]:
    basic_names = (
        "stigmerig_task_create", "stigmerig_task_list", "stigmerig_task_get",
        "stigmerig_task_claim", "stigmerig_task_fail", "stigmerig_task_cancel", "stigmerig_task_defer",
    )
    if tool_name not in basic_names:
        return None
    return _RIG_INPROC_HANDLERS[tool_name](arguments, rig, rig.rig_dir, "")


def _inproc_misc(tool_name: str, arguments: Mapping[str, Any], rig: Any, resolved_rig: Path) -> tuple[int, str]:
    handler = _RIG_INPROC_HANDLERS.get(tool_name) or _NATIVE_INPROC_HANDLERS.get(tool_name)
    if handler is None:
        raise ValueError(f"Unknown in-process tool: {tool_name}")
    return handler(arguments, rig, resolved_rig, "")
