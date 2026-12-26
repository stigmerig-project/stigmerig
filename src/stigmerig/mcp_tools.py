"""Typed 36-tool MCP catalog and safe CLI argv builder for StigmeRig."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import sys
from typing import Any, Mapping, Optional

from stigmerig.capabilities import (
    CORE_CAPABILITIES,
    CapabilitySpec,
    to_compact_descriptions,
    to_compact_router_map,
    to_mcp_tool_schema,
)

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


_CLI_META: dict[str, dict[str, Any]] = {
    "stigmerig_guide": {"json_flag": True},
    "stigmerig_plan_phases": {"path_fields": ("plan",), "json_flag": True},
    "stigmerig_plan_advance": {"path_fields": ("plan",), "json_flag": True},
    "stigmerig_task_claim": {"json_flag": True},
    "stigmerig_task_review": {
        "repeatable": ("evidence", "touched"),
        "list_path_fields": ("evidence", "touched"),
    },
    "stigmerig_task_approve": {
        "repeatable": ("evidence", "touched", "follow_up"),
        "list_path_fields": ("evidence", "touched"),
        "pass_session_id": True,
    },
    "stigmerig_task_done": {
        "repeatable": ("evidence", "touched", "follow_up"),
        "list_path_fields": ("evidence", "touched"),
        "timeout_sec": 60,
        "pass_session_id": True,
    },
    "stigmerig_task_cancel": {"json_flag": True},
    "stigmerig_task_defer": {"json_flag": True},
    "stigmerig_secrets_scan": {
        "multi_value": ("paths",),
        "list_path_fields": ("paths",),
        "json_flag": True,
    },
    "stigmerig_traps_scan": {
        "path_fields": ("registry", "baseline"),
        "json_flag": True,
    },
    "stigmerig_traps_verify_receipt": {"path_fields": ("file",), "json_flag": True},
    "stigmerig_health_diff": {"json_flag": True, "timeout_sec": 60},
    "stigmerig_needs_you": {"json_flag": True},
    "stigmerig_press": {"repeatable": ("rigs",), "list_path_fields": ("rigs",)},
    "stigmerig_pushback_check": {
        "multi_value": ("paths",),
        "list_path_fields": ("paths",),
        "json_flag": True,
    },
    "stigmerig_escalation_check": {"json_flag": True},
    "stigmerig_doctor": {"json_flag": True},
    "stigmerig_policy_check": {"json_flag": True},
    "stigmerig_policy_diff": {"json_flag": True},
    "stigmerig_audit_summary": {"json_flag": True},
    "stigmerig_audit_verify": {"path_fields": ("witness",), "json_flag": True},
    "stigmerig_nist_report": {"repeatable": ("require_control",)},
    "stigmerig_telemetry_budget": {"json_flag": True},
    "stigmerig_telemetry_rbac": {"json_flag": True},
    "stigmerig_telemetry_bundle": {
        "path_fields": ("verify_manifest", "verify_bundle"),
        "json_flag": True,
    },
    "stigmerig_telemetry_bands": {"json_flag": True},
    "stigmerig_telemetry_metrics": {"json_flag": True},
    "stigmerig_telemetry_friction": {"json_flag": True},
}


def _build_tool_spec(cap: CapabilitySpec) -> ToolSpec:
    """Derive a ToolSpec from a CapabilitySpec and per-tool CLI dispatch metadata."""
    opts = _CLI_META.get(cap.name, {})
    tool_def = to_mcp_tool_schema(cap)
    flag_map = {p.name: p.cli_flag for p in cap.params if p.cli_flag is not None}
    bool_flags = frozenset(p.name for p in cap.params if p.json_type == "boolean" and p.cli_flag is not None)
    return ToolSpec(
        name=cap.name,
        description=cap.description,
        subcommand=cap.cli_verb,
        input_schema=tool_def["inputSchema"],
        flag_map=flag_map,
        repeatable_flags=frozenset(opts.get("repeatable", ())),
        bool_flags=bool_flags,
        path_fields=frozenset(opts.get("path_fields", ())),
        list_path_fields=frozenset(opts.get("list_path_fields", ())),
        multi_value_flags=frozenset(opts.get("multi_value", ())),
        json_flag=bool(opts.get("json_flag", False)),
        timeout_sec=int(opts.get("timeout_sec", 30)),
        pass_session_id=bool(opts.get("pass_session_id", False)),
    )


_CORE_CAP_MAP: dict[str, CapabilitySpec] = {cap.name: cap for cap in CORE_CAPABILITIES}

COMPACT_TOOL_MAP: dict[str, tuple[str, ...]] = to_compact_router_map()

_COMPACT_DESCRIPTIONS: dict[str, str] = to_compact_descriptions()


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
                        "rig_dir": {"type": "string", "description": "Optional repo-relative .stigmerig directory."},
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
        for spec in (_build_tool_spec(cap) for cap in CORE_CAPABILITIES)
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
    spec = _build_tool_spec(_CORE_CAP_MAP[tool_name])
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
