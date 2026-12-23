"""Typed 36-tool MCP catalog and safe CLI argv builder for StigmeRig."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import sys
from typing import Any, Mapping, Optional

FORBIDDEN_FLAGS: frozenset[str] = frozenset(
    {
        "--allow-self-approval",
        "--force-backpressure",
        "--approve-health-waiver",
        "--write-baseline",
    }
)


@dataclass(frozen=True)
class ToolSpec:
    """Schema and CLI mapping definition for a single typed StigmeRig MCP tool."""

    name: str
    description: str
    subcommand: tuple[str, ...]
    input_schema: dict[str, Any]
    flag_map: dict[str, str]
    repeatable_flags: frozenset[str] = frozenset()
    bool_flags: frozenset[str] = frozenset()
    path_fields: frozenset[str] = frozenset()
    list_path_fields: frozenset[str] = frozenset()
    multi_value_flags: frozenset[str] = frozenset()
    json_flag: bool = False
    timeout_sec: int = 30
    pass_session_id: bool = False


def _schema(props: dict[str, dict[str, Any]], required: tuple[str, ...] = ()) -> dict[str, Any]:
    """Build a JSON Schema object that always includes optional repo-relative rig_dir."""
    full_props: dict[str, dict[str, Any]] = {
        "rig_dir": {"type": "string", "description": "Repo-relative .stigmerig directory (default .stigmerig)"},
        **props,
    }
    schema: dict[str, Any] = {"type": "object", "properties": full_props, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return schema


def _str_prop(desc: str) -> dict[str, Any]:
    return {"type": "string", "description": desc}


def _int_prop(desc: str) -> dict[str, Any]:
    return {"type": "integer", "description": desc}


def _bool_prop(desc: str) -> dict[str, Any]:
    return {"type": "boolean", "description": desc}


def _str_or_list_prop(desc: str) -> dict[str, Any]:
    return {"oneOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}], "description": desc}


def _str_list_prop(desc: str) -> dict[str, Any]:
    return {"type": "array", "items": {"type": "string"}, "description": desc}


def _spec(
    name: str,
    description: str,
    subcommand: tuple[str, ...],
    props: dict[str, dict[str, Any]],
    flag_map: dict[str, str],
    **opts: Any,
) -> ToolSpec:
    """Construct a ToolSpec while keeping parameter count minimal."""
    return ToolSpec(
        name=name,
        description=description,
        subcommand=subcommand,
        input_schema=_schema(props, opts.get("required", ())),
        flag_map=flag_map,
        repeatable_flags=frozenset(opts.get("repeatable", ())),
        bool_flags=frozenset(opts.get("bool_fields", ())),
        path_fields=frozenset(opts.get("path_fields", ())),
        list_path_fields=frozenset(opts.get("list_path_fields", ())),
        multi_value_flags=frozenset(opts.get("multi_value", ())),
        json_flag=bool(opts.get("json_flag", False)),
        timeout_sec=int(opts.get("timeout_sec", 30)),
        pass_session_id=bool(opts.get("pass_session_id", False)),
    )


_SPECS: tuple[ToolSpec, ...] = (
    _spec(
        "stigmerig_guide",
        "Inspect StigmeRig L1 capability guide or topic reference.",
        ("guide",),
        {"tier": _str_prop("Guide tier (L1)"), "topic": _str_prop("Optional guide topic")},
        {"tier": "--tier", "topic": "--topic"},
        json_flag=True,
    ),
    _spec(
        "stigmerig_plan_phases",
        "Parse markdown plan phases and completion counts.",
        ("plan", "phases"),
        {"plan": _str_prop("Repo-relative markdown plan path")},
        {"plan": "--plan"},
        required=("plan",),
        path_fields=("plan",),
        json_flag=True,
    ),
    _spec(
        "stigmerig_plan_advance",
        "Seed tasks for the next rolling-wave phase from a plan.",
        ("plan", "advance"),
        {
            "epic": _str_prop("Parent epic task ID"),
            "plan": _str_prop("Repo-relative markdown plan path"),
            "phase": _str_prop("Optional explicit phase ID"),
            "author": _str_prop("Author attribution"),
            "dry_run": _bool_prop("Preview without mutating queue"),
        },
        {"epic": "--epic", "plan": "--plan", "phase": "--phase", "author": "--author", "dry_run": "--dry-run"},
        required=("epic", "plan"),
        bool_fields=("dry_run",),
        path_fields=("plan",),
        json_flag=True,
    ),
    _spec(
        "stigmerig_task_create",
        "Create a task or epic in the StigmeRig queue.",
        ("task", "create"),
        {
            "id": _str_prop("Unique task ID"),
            "title": _str_prop("Task title"),
            "parent": _str_prop("Optional parent epic ID"),
            "tags": _str_prop("Comma-separated tags"),
            "author": _str_prop("Author name"),
            "archetype": _str_prop("Assigned archetype"),
            "priority": _int_prop("Integer priority"),
        },
        {
            "id": "--id",
            "title": "--title",
            "parent": "--parent",
            "tags": "--tags",
            "author": "--author",
            "archetype": "--archetype",
            "priority": "--priority",
        },
        required=("id", "title"),
    ),
    _spec(
        "stigmerig_task_list",
        "List tasks in the StigmeRig queue with optional filters.",
        ("task", "list"),
        {"status": _str_prop("Optional status filter"), "parent": _str_prop("Optional parent ID filter")},
        {"status": "--status", "parent": "--parent"},
    ),
    _spec(
        "stigmerig_task_get",
        "Retrieve full details for a single task ID.",
        ("task", "get"),
        {"id": _str_prop("Task ID")},
        {"id": "--id"},
        required=("id",),
    ),
    _spec(
        "stigmerig_task_claim",
        "Acquire an atomic CAS lease on a task.",
        ("task", "claim"),
        {"id": _str_prop("Task ID"), "agent": _str_prop("Claiming agent"), "ttl": _int_prop("Lease TTL seconds")},
        {"id": "--id", "agent": "--agent", "ttl": "--ttl"},
        required=("id", "agent"),
        json_flag=True,
    ),
    _spec(
        "stigmerig_task_review",
        "Submit a claimed task for independent review.",
        ("task", "review"),
        {
            "id": _str_prop("Task ID"),
            "agent": _str_prop("Submitting agent"),
            "summary": _str_prop("Change and verification summary"),
            "verification_cmd": _str_prop("Verification command run"),
            "evidence": _str_or_list_prop("Repo-relative evidence file path(s)"),
            "touched": _str_or_list_prop("Repo-relative touched file path(s)"),
            "check_code_health": _bool_prop("Enforce code-health diff ratchet"),
        },
        {
            "id": "--id",
            "agent": "--agent",
            "summary": "--summary",
            "verification_cmd": "--verification-cmd",
            "evidence": "--evidence",
            "touched": "--touched",
            "check_code_health": "--check-code-health",
        },
        required=("id", "agent", "summary"),
        repeatable=("evidence", "touched"),
        bool_fields=("check_code_health",),
        list_path_fields=("evidence", "touched"),
    ),
    _spec(
        "stigmerig_task_approve",
        "Approve a task in review as an independent verifier.",
        ("task", "approve"),
        {
            "id": _str_prop("Task ID"),
            "verifier": _str_prop("Independent verifier"),
            "evidence": _str_or_list_prop("Repo-relative evidence file path(s)"),
            "touched": _str_or_list_prop("Repo-relative touched file path(s)"),
            "follow_up": _str_or_list_prop("Follow-up task title(s)"),
            "check_code_health": _bool_prop("Enforce code-health diff ratchet"),
        },
        {
            "id": "--id",
            "verifier": "--verifier",
            "evidence": "--evidence",
            "touched": "--touched",
            "follow_up": "--follow-up",
            "check_code_health": "--check-code-health",
        },
        required=("id", "verifier"),
        repeatable=("evidence", "touched", "follow_up"),
        bool_fields=("check_code_health",),
        list_path_fields=("evidence", "touched"),
        pass_session_id=True,
    ),
    _spec(
        "stigmerig_task_done",
        "Complete a task with optional verifier and evidence receipts.",
        ("task", "done"),
        {
            "id": _str_prop("Task ID"),
            "agent": _str_prop("Implementing agent"),
            "verifier": _str_prop("Independent verifier"),
            "evidence": _str_or_list_prop("Repo-relative evidence file path(s)"),
            "follow_up": _str_or_list_prop("Follow-up task title(s)"),
            "touched": _str_or_list_prop("Repo-relative touched file path(s)"),
            "check_code_health": _bool_prop("Enforce code-health diff ratchet"),
        },
        {
            "id": "--id",
            "agent": "--agent",
            "verifier": "--verifier",
            "evidence": "--evidence",
            "follow_up": "--follow-up",
            "touched": "--touched",
            "check_code_health": "--check-code-health",
        },
        required=("id", "agent"),
        repeatable=("evidence", "touched", "follow_up"),
        bool_fields=("check_code_health",),
        list_path_fields=("evidence", "touched"),
        timeout_sec=60,
        pass_session_id=True,
    ),
    _spec(
        "stigmerig_task_fail",
        "Mark a task as blocked or failed with a reason.",
        ("task", "fail"),
        {
            "id": _str_prop("Task ID"),
            "agent": _str_prop("Reporting agent"),
            "reason": _str_prop("Blocker reason"),
            "friction": _str_prop("Optional friction note"),
        },
        {"id": "--id", "agent": "--agent", "reason": "--reason", "friction": "--friction"},
        required=("id", "agent", "reason"),
    ),
    _spec(
        "stigmerig_task_cancel",
        "Cancel a task atomically (terminal status) with an audit reason.",
        ("task", "cancel"),
        {
            "id": _str_prop("Task ID"),
            "agent": _str_prop("Reporting agent"),
            "reason": _str_prop("Cancellation reason"),
        },
        {"id": "--id", "agent": "--agent", "reason": "--reason"},
        required=("id", "agent", "reason"),
        json_flag=True,
    ),
    _spec(
        "stigmerig_task_defer",
        "Defer a task back to todo with the deferred tag and an audit reason.",
        ("task", "defer"),
        {
            "id": _str_prop("Task ID"),
            "agent": _str_prop("Reporting agent"),
            "reason": _str_prop("Deferral reason"),
        },
        {"id": "--id", "agent": "--agent", "reason": "--reason"},
        required=("id", "agent", "reason"),
        json_flag=True,
    ),
    _spec(
        "stigmerig_audit_log",
        "Append a WORM SHA-256 audit log entry.",
        ("audit", "log"),
        {
            "task": _str_prop("Task ID"),
            "action": _str_prop("Action label"),
            "agent": _str_prop("Acting agent"),
            "status": _str_prop("Verification status"),
            "payload": _str_prop("Optional payload"),
        },
        {"task": "--task", "action": "--action", "agent": "--agent", "status": "--status", "payload": "--payload"},
        required=("task", "action", "agent", "status"),
    ),
    _spec(
        "stigmerig_board_sync",
        "Synchronize read-only Task_Board.md from SQLite queue.",
        ("board", "sync"),
        {},
        {},
        json_flag=False,
    ),
    _spec(
        "stigmerig_secrets_scan",
        "Scan repo paths, staged files, or git history for secrets.",
        ("secrets", "scan"),
        {
            "staged": _bool_prop("Scan git staged files"),
            "paths": _str_list_prop("Repo-relative path(s) to scan"),
            "git_history": _int_prop("Recent commits to scan"),
        },
        {"staged": "--staged", "paths": "--paths", "git_history": "--git-history"},
        bool_fields=("staged",),
        multi_value=("paths",),
        list_path_fields=("paths",),
        json_flag=True,
    ),
    _spec(
        "stigmerig_traps_scan",
        "Scan source files against active trap invariants.",
        ("traps", "scan"),
        {
            "registry": _str_prop("Repo-relative trap registry JSON"),
            "include_candidates": _bool_prop("Include candidate traps"),
            "baseline": _str_prop("Repo-relative baseline JSON"),
        },
        {"registry": "--registry", "include_candidates": "--include-candidates", "baseline": "--baseline"},
        bool_fields=("include_candidates",),
        path_fields=("registry", "baseline"),
        json_flag=True,
    ),
    _spec(
        "stigmerig_traps_verify_receipt",
        "Validate a Hunter-Verifier AppSec receipt JSON file.",
        ("traps", "verify-receipt"),
        {"file": _str_prop("Repo-relative receipt JSON file")},
        {"file": "--file"},
        required=("file",),
        path_fields=("file",),
        json_flag=True,
    ),
    _spec(
        "stigmerig_health_diff",
        "Audit monotonic code health across a git diff.",
        ("health", "diff"),
        {"base": _str_prop("Base git ref"), "target": _str_prop("Optional target git ref")},
        {"base": "--base", "target": "--target"},
        json_flag=True,
        timeout_sec=60,
    ),
    _spec(
        "stigmerig_needs_you",
        "List tasks awaiting human escalation or review verification (read-only).",
        ("task", "list"),
        {"status": _str_prop("Filter status (waiting_human, blocked, or review)"), "parent": _str_prop("Optional parent epic ID")},
        {"status": "--status", "parent": "--parent"},
        json_flag=True,
    ),
    _spec(
        "stigmerig_press",
        "Render three-tier Post, Journal, or Front Page progress digest (read-only).",
        ("press",),
        {"scope": _str_prop("Digest tier (front_page, journal, post)"), "id": _str_prop("Optional epic or task ID"), "format": _str_prop("Output format (json or markdown)")},
        {"scope": "--scope", "id": "--id", "format": "--format"},
    ),
    _spec(
        "stigmerig_pushback_check",
        "Run deterministic preflight pushback tripwires on repo-relative paths (read-only).",
        ("pushback", "check"),
        {"paths": _str_or_list_prop("Repo-relative paths to check"), "task": _str_prop("Optional task ID"), "new_subsystem": _bool_prop("Flag new subsystem creation")},
        {"paths": "--paths", "task": "--task", "new_subsystem": "--new-subsystem"},
        required=("paths",),
        bool_fields=("new_subsystem",),
        multi_value=("paths",),
        list_path_fields=("paths",),
        json_flag=True,
    ),
    _spec(
        "stigmerig_escalation_check",
        "Check effective escalation band, CODEOWNERS owners, and fan-in drift (read-only).",
        ("escalation", "check"),
        {"scope": _str_prop("Repo-relative scope path"), "decision_class": _str_prop("Optional decision class"), "tags": _str_prop("Comma-separated task tags"), "fan_in": _int_prop("Optional fan-in count override")},
        {"scope": "--scope", "decision_class": "--decision-class", "tags": "--tags", "fan_in": "--fan-in"},
        required=("scope",),
        json_flag=True,
    ),
    _spec(
        "stigmerig_doctor",
        "Run read-only 4-chunk health triage with optional skill drift and strict mode.",
        ("doctor",),
        {"check_skills": _bool_prop("Include read-only installed skill drift and version check"), "strict": _bool_prop("Fail on warnings as well as critical issues")},
        {"check_skills": "--check-skills", "strict": "--strict"},
        bool_fields=("check_skills", "strict"),
        json_flag=True,
    ),
    _spec(
        "stigmerig_policy_check",
        "Validate rig.json policy schema and coherence fail-closed (read-only).",
        ("policy", "check"),
        {"strict": _bool_prop("Fail on warnings as well as policy violations")},
        {"strict": "--strict"},
        bool_fields=("strict",),
        json_flag=True,
    ),
    _spec(
        "stigmerig_policy_diff",
        "Preview additive rig.json policy profile upgrades (solo|team|enterprise) fail-closed (read-only).",
        ("policy", "diff"),
        {"profile": {"type": "string", "enum": ["solo", "team", "enterprise"], "description": "Target profile to preview (solo, team, or enterprise)"}},
        {"profile": "--profile"},
        required=("profile",),
        json_flag=True,
    ),
    _spec(
        "stigmerig_audit_summary",
        "Emit compact read-only audit digest without raw payloads.",
        ("audit", "summary"),
        {"min_entries": _int_prop("Minimum verified audit entries required (anti-truncation floor)")},
        {"min_entries": "--min-entries"},
        json_flag=True,
    ),
    _spec(
        "stigmerig_audit_verify",
        "Verify WORM audit SHA-256 chain integrity, optional Merkle witness receipt, and entry floor (read-only).",
        ("audit", "verify"),
        {
            "witness": _str_prop("Optional repo-relative witness JSON receipt path to verify alongside audit.db"),
            "min_entries": _int_prop("Minimum verified audit entries required (anti-truncation floor)"),
        },
        {"witness": "--witness", "min_entries": "--min-entries"},
        path_fields=("witness",),
        json_flag=True,
    ),
    _spec(
        "stigmerig_nist_report",
        "Export read-only NIST AI / SP 800-218A / CAISI report with optional control assertions.",
        ("audit", "report"),
        {
            "require_control": _str_or_list_prop("Required control ID(s) that must have status 'met'"),
            "strict": _bool_prop("Fail closed (exit 1) if any control is not 'met'"),
            "min_entries": _int_prop("Minimum verified audit entries required (anti-truncation floor)"),
            "format": _str_prop("Output format (json or markdown)"),
        },
        {"require_control": "--require-control", "strict": "--strict", "min_entries": "--min-entries", "format": "--format"},
        bool_fields=("strict",),
        repeatable=("require_control",),
        json_flag=False,
    ),
    _spec(
        "stigmerig_telemetry_budget",
        "Evaluate recorded token and USD spend against rig.json budgets (read-only).",
        ("telemetry", "budget"),
        {"strict": _bool_prop("Fail (exit 1) on budget warning/downgrade while preserving exit 2 on halt")},
        {"strict": "--strict"},
        bool_fields=("strict",),
        json_flag=True,
    ),
    _spec(
        "stigmerig_telemetry_rbac",
        "Summarize aggregate MCP RBAC allow/deny counters without database writes (read-only).",
        ("telemetry", "rbac"),
        {"strict": _bool_prop("Fail (exit 1) when recorded deny count > 0")},
        {"strict": "--strict"},
        bool_fields=("strict",),
        json_flag=True,
    ),
    _spec(
        "stigmerig_telemetry_bundle",
        "Export redacted governance evidence bundle/manifest or verify saved bundles offline (read-only).",
        ("telemetry", "bundle"),
        {
            "manifest": _bool_prop("Emit compact deterministic integrity manifest instead of full bundle"),
            "verify_manifest": _str_prop("Repo-relative governance bundle manifest JSON file to verify"),
            "verify_bundle": _str_prop("Repo-relative saved governance bundle JSON file to verify offline"),
            "min_entries": _int_prop("Minimum verified audit entries required (requires verify_bundle or verify_manifest)"),
        },
        {
            "manifest": "--manifest",
            "verify_manifest": "--verify-manifest",
            "verify_bundle": "--verify-bundle",
            "min_entries": "--min-entries",
        },
        bool_fields=("manifest",),
        path_fields=("verify_manifest", "verify_bundle"),
        json_flag=True,
    ),
    _spec(
        "stigmerig_telemetry_otel",
        "Export read-only OpenTelemetry GenAI and optional governance spans without file writes.",
        ("telemetry", "otel"),
        {
            "include_governance": _bool_prop(
                "Include read-only stigmerig.mcp_rbac and stigmerig.audit_chain governance spans"
            ),
        },
        {"include_governance": "--include-governance"},
        bool_fields=("include_governance",),
        json_flag=False,
    ),
    _spec(
        "stigmerig_telemetry_bands",
        "Evaluate Western Electric statistical control bands across task metrics without writes (read-only).",
        ("telemetry", "bands"),
        {},
        {},
        json_flag=True,
    ),
    _spec(
        "stigmerig_telemetry_metrics",
        "Export task duration, Anti-DMV ratios, wave topology, control bands, budget, and RBAC metrics (read-only).",
        ("telemetry", "metrics"),
        {},
        {},
        json_flag=True,
    ),
    _spec(
        "stigmerig_telemetry_friction",
        "Export active post-ship agent friction notes without archiving or disk writes (read-only).",
        ("telemetry", "friction"),
        {"limit": _int_prop("Maximum recent active friction entries to return (default 100)")},
        {"limit": "--limit"},
        json_flag=True,
    ),
)

TOOL_SPECS: dict[str, ToolSpec] = {spec.name: spec for spec in _SPECS}

COMPACT_TOOL_MAP: dict[str, tuple[str, ...]] = {
    "stigmerig_discover": ("guide", "doctor", "policy_check", "policy_diff"),
    "stigmerig_task": (
        "task_create",
        "task_list",
        "task_get",
        "task_claim",
        "task_review",
        "task_approve",
        "task_done",
        "task_fail",
        "task_cancel",
        "task_defer",
        "plan_phases",
        "plan_advance",
        "board_sync",
    ),
    "stigmerig_gate": (
        "secrets_scan",
        "traps_scan",
        "traps_verify_receipt",
        "health_diff",
        "pushback_check",
        "escalation_check",
    ),
    "stigmerig_oversight": (
        "needs_you",
        "press",
        "audit_log",
        "audit_verify",
        "audit_summary",
        "nist_report",
        "telemetry_budget",
        "telemetry_rbac",
        "telemetry_bundle",
        "telemetry_otel",
        "telemetry_bands",
        "telemetry_metrics",
        "telemetry_friction",
    ),
}

_COMPACT_DESCRIPTIONS: dict[str, str] = {
    "stigmerig_discover": "Route discovery and policy inspection actions (guide, doctor, policy_check, policy_diff).",
    "stigmerig_task": "Route task, plan, and board lifecycle actions.",
    "stigmerig_gate": "Route security, trap, health, pushback, and escalation gate actions.",
    "stigmerig_oversight": "Route oversight, digest, audit, NIST, and telemetry actions.",
}


def resolve_compact_tool_action(router_name: str, action: Any) -> str:
    """Resolve a compact router tool and action name to its canonical stigmerig_* tool name."""
    actions = COMPACT_TOOL_MAP.get(router_name)
    if actions is None:
        raise ValueError(f"Unknown compact router tool: {router_name}")
    if not isinstance(action, str) or action not in actions:
        raise ValueError(f"Invalid action {action!r} for {router_name}; valid: {', '.join(actions)}")
    return f"stigmerig_{action}"


def list_compact_tool_definitions(
    allowed_predicate: Optional[Any] = None,
) -> list[dict[str, Any]]:
    """Return compact 4-router MCP tool definitions filtered by an optional tool-name predicate."""
    defs: list[dict[str, Any]] = []
    for router_name, actions in COMPACT_TOOL_MAP.items():
        allowed_actions = [
            act for act in actions
            if allowed_predicate is None or bool(allowed_predicate(f"stigmerig_{act}"))
        ]
        if not allowed_actions:
            continue
        defs.append(
            {
                "name": router_name,
                "description": _COMPACT_DESCRIPTIONS[router_name],
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": {
                            "type": "string",
                            "enum": allowed_actions,
                            "description": "Underlying StigmeRig action to execute.",
                        },
                        "rig_dir": _str_prop("Optional repo-relative .stigmerig directory."),
                        "args": {
                            "type": "object",
                            "description": "Arguments forwarded verbatim to the target action.",
                        },
                    },
                    "required": ["action"],
                    "additionalProperties": False,
                },
            }
        )
    return defs


def list_tool_definitions() -> list[dict[str, Any]]:
    """Return MCP tools/list entries for all 36 typed StigmeRig tools."""
    return [
        {"name": spec.name, "description": spec.description, "inputSchema": spec.input_schema}
        for spec in _SPECS
    ]


def _normalize_string_items(key: str, value: Any, allow_empty: bool = False) -> list[str]:
    """Validate and coerce a string or list-of-strings argument."""
    items = [value] if isinstance(value, str) else list(value)
    if not allow_empty and not items:
        raise ValueError(f"Argument '{key}' must be a non-empty list of strings")
    if any(not isinstance(item, str) or not item for item in items):
        raise ValueError(f"Argument '{key}' entries must be non-empty strings")
    return items


def _assert_no_flag_prefix(key: str, value: str) -> None:
    """Reject leading-dash values on path and list fields to prevent option injection."""
    if value.strip().startswith("-"):
        raise ValueError(f"Argument '{key}' cannot start with '-'")


def _validate_scalar_schema(spec: ToolSpec, key: str, value: Any) -> None:
    """Enforce declared integer type and enum constraints without altering error-surface defaults."""
    prop = (spec.input_schema.get("properties") or {}).get(key) or {}
    if prop.get("type") == "integer" and (isinstance(value, bool) or not isinstance(value, int)):
        raise ValueError(f"Argument '{key}' must be an integer")
    if "enum" in prop and value not in prop["enum"]:
        raise ValueError(f"Argument '{key}' must be one of {prop['enum']!r}")


def _append_field_args(argv: list[str], spec: ToolSpec, key: str, value: Any) -> None:
    """Append CLI flags for a single validated schema field."""
    if value is None:
        return
    flag = spec.flag_map[key]
    if flag in FORBIDDEN_FLAGS:
        raise ValueError(f"Forbidden flag mapped for '{key}': {flag}")
    if key in spec.bool_flags:
        if not isinstance(value, bool):
            raise ValueError(f"Argument '{key}' must be boolean")
        if value:
            argv.append(flag)
        return
    if key in spec.multi_value_flags:
        items = _normalize_string_items(key, value, allow_empty=False)
        for item in items:
            _assert_no_flag_prefix(key, item)
        argv.extend([flag, *items])
        return
    if key in spec.repeatable_flags:
        for item in _normalize_string_items(key, value, allow_empty=True):
            _assert_no_flag_prefix(key, item)
            argv.extend([flag, item])
        return
    if isinstance(value, bool):
        raise ValueError(f"Argument '{key}' cannot be boolean")
    _validate_scalar_schema(spec, key, value)
    sval = str(value)
    if key in spec.path_fields:
        _assert_no_flag_prefix(key, sval)
    if not isinstance(value, int) and sval.startswith("-"):
        argv.append(f"{flag}={sval}")
    else:
        argv.extend([flag, sval])


def build_argv(
    tool_name: str,
    arguments: Mapping[str, Any],
    resolved_rig: Path,
    *,
    session_id: Optional[str] = None,
    python_executable: Optional[str] = None,
) -> list[str]:
    """Build a safe subprocess argv list from a typed tool name and arguments."""
    spec = TOOL_SPECS[tool_name]
    if not isinstance(arguments, Mapping):
        raise ValueError("Tool arguments must be an object mapping")

    allowed_keys = set(spec.input_schema["properties"].keys())
    unknown = set(arguments.keys()) - allowed_keys
    if unknown:
        raise ValueError(f"Unknown argument(s) for {tool_name}: {sorted(unknown)}")

    for req in spec.input_schema.get("required", ()):
        val = arguments.get(req)
        if val is None or (isinstance(val, str) and not val.strip()):
            raise ValueError(f"Missing required argument '{req}' for {tool_name}")

    exe = python_executable or sys.executable
    argv = [exe, "-m", "stigmerig", "--rig-dir", str(resolved_rig), *spec.subcommand]
    for key in spec.flag_map:
        if key in arguments:
            _append_field_args(argv, spec, key, arguments[key])
    if tool_name == "stigmerig_secrets_scan":
        argv.extend(["--root", str(resolved_rig.parent)])
    if spec.json_flag:
        argv.append("--json")
    if spec.pass_session_id and session_id:
        argv.extend(["--session-id", session_id])
    return argv
