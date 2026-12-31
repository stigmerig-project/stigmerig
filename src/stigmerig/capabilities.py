"""Pure single-source capability registry for StigmeRig MCP tools and routers."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Optional, Sequence

COMPANION_APP_URI = "ui://stigmerig/companion.html"


@dataclass(frozen=True)
class ParamSpec:
    """Declarative specification for a single capability parameter."""

    name: str
    json_type: str
    required: bool = False
    default: Any = None
    description: str = ""
    cli_flag: Optional[str] = None
    enum: Optional[tuple[str, ...]] = None


@dataclass(frozen=True)
class CapabilitySpec:
    """Single-source specification for an MCP tool, router, or companion tool."""

    name: str
    surface: str
    group: str
    description: str
    params: tuple[ParamSpec, ...]
    rbac_roles: tuple[str, ...] = ()
    cli_verb: tuple[str, ...] = ()
    high_friction: bool = False
    title: Optional[str] = None
    meta: Optional[dict[str, Any]] = None


def _param(
    name: str,
    json_type: str,
    *,
    required: bool = False,
    description: str = "",
    **opts: Any,
) -> ParamSpec:
    """Construct a ParamSpec while keeping explicit parameter count within Core-4."""
    return ParamSpec(
        name=name,
        json_type=json_type,
        required=required,
        default=opts.get("default"),
        description=description,
        cli_flag=opts.get("cli_flag"),
        enum=opts.get("enum"),
    )


def _cap(
    name: str,
    surface: str,
    group: str,
    description: str,
    params: tuple[ParamSpec, ...],
    **opts: Any,
) -> CapabilitySpec:
    """Construct a CapabilitySpec while keeping explicit parameter count within Core-4."""
    return CapabilitySpec(
        name=name,
        surface=surface,
        group=group,
        description=description,
        params=params,
        rbac_roles=opts.get("rbac_roles", ()),
        cli_verb=opts.get("cli_verb", ()),
        high_friction=bool(opts.get("high_friction", False)),
        title=opts.get("title"),
        meta=opts.get("meta"),
    )


def _param_to_json_schema(param: ParamSpec) -> dict[str, Any]:
    """Project a single ParamSpec into a Draft 2020-12 JSON Schema property dict."""
    if param.json_type == "string_or_list":
        prop: dict[str, Any] = {"oneOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}]}
    elif param.json_type == "string_list":
        prop = {"type": "array", "items": {"type": "string"}}
    else:
        prop = {"type": param.json_type}
    if param.enum is not None:
        prop["enum"] = list(param.enum)
    if param.description:
        prop["description"] = param.description
    return prop


def to_mcp_tool_schema(spec: CapabilitySpec) -> dict[str, Any]:
    """Project a CapabilitySpec into an exact MCP tool definition dictionary."""
    props = {param.name: _param_to_json_schema(param) for param in spec.params}
    required = [param.name for param in spec.params if param.required]
    input_schema: dict[str, Any] = {"type": "object", "properties": props, "additionalProperties": False}
    if required:
        input_schema["required"] = required
    out: dict[str, Any] = {"name": spec.name}
    if spec.title is not None:
        out["title"] = spec.title
    out["description"] = spec.description
    out["inputSchema"] = input_schema
    if spec.meta is not None:
        out["_meta"] = deepcopy(spec.meta)
    return out


def to_compact_router_map(
    specs: Sequence[CapabilitySpec] | None = None,
) -> dict[str, tuple[str, ...]]:
    """Derive COMPACT_TOOL_MAP from compact router CapabilitySpec entries."""
    source = COMPACT_ROUTER_CAPABILITIES if specs is None else specs
    result: dict[str, tuple[str, ...]] = {}
    for spec in source:
        action_param = next((p for p in spec.params if p.name == "action" and p.enum is not None), None)
        if action_param is not None and action_param.enum is not None:
            result[spec.name] = action_param.enum
    return result


def to_compact_descriptions(
    specs: Sequence[CapabilitySpec] | None = None,
) -> dict[str, str]:
    """Derive _COMPACT_DESCRIPTIONS from compact router CapabilitySpec entries."""
    source = COMPACT_ROUTER_CAPABILITIES if specs is None else specs
    return {spec.name: spec.description for spec in source}


def to_guide_summary(spec: CapabilitySpec) -> dict[str, Any]:
    """Project a compact guide summary row from a CapabilitySpec."""
    return {
        "name": spec.name,
        "surface": spec.surface,
        "group": spec.group,
        "cli_verb": " ".join(spec.cli_verb),
        "required_params": [p.name for p in spec.params if p.required],
        "high_friction": spec.high_friction,
    }


CORE_CAPABILITIES: tuple[CapabilitySpec, ...] = (
    _cap(
        'stigmerig_guide',
        "mcp_core",
        'discover',
        'Inspect StigmeRig L1 capability guide or topic reference.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('tier', 'string', description='Guide tier (L1)', cli_flag='--tier'),
            _param('topic', 'string', description='Optional guide topic', cli_flag='--topic'),
        ),
        rbac_roles=('readonly', 'builder', 'verifier', 'auditor'),
        cli_verb=('guide',),
    ),
    _cap(
        'stigmerig_plan_phases',
        "mcp_core",
        'task',
        'Parse markdown plan phases and completion counts.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('plan', 'string', required=True, description='Repo-relative markdown plan path', cli_flag='--plan'),
        ),
        rbac_roles=('admin',),
        cli_verb=('plan', 'phases'),
    ),
    _cap(
        'stigmerig_plan_advance',
        "mcp_core",
        'task',
        'Seed tasks for the next rolling-wave phase from a plan.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('epic', 'string', required=True, description='Parent epic task ID', cli_flag='--epic'),
            _param('plan', 'string', required=True, description='Repo-relative markdown plan path', cli_flag='--plan'),
            _param('phase', 'string', description='Optional explicit phase ID', cli_flag='--phase'),
            _param('author', 'string', description='Author attribution', cli_flag='--author'),
            _param('dry_run', 'boolean', description='Preview without mutating queue', cli_flag='--dry-run'),
        ),
        rbac_roles=('admin',),
        cli_verb=('plan', 'advance'),
    ),
    _cap(
        'stigmerig_task_create',
        "mcp_core",
        'task',
        'Create a task or epic in the StigmeRig queue.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('id', 'string', required=True, description='Unique task ID', cli_flag='--id'),
            _param('title', 'string', required=True, description='Task title', cli_flag='--title'),
            _param('parent', 'string', description='Optional parent epic ID', cli_flag='--parent'),
            _param('tags', 'string', description='Comma-separated tags', cli_flag='--tags'),
            _param('author', 'string', description='Author name', cli_flag='--author'),
            _param('archetype', 'string', description='Assigned archetype', cli_flag='--archetype'),
            _param('priority', 'integer', description='Integer priority', cli_flag='--priority'),
        ),
        rbac_roles=('admin',),
        cli_verb=('task', 'create'),
    ),
    _cap(
        'stigmerig_task_list',
        "mcp_core",
        'task',
        'List tasks in the StigmeRig queue with optional filters.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('status', 'string', description='Optional status filter', cli_flag='--status'),
            _param('parent', 'string', description='Optional parent ID filter', cli_flag='--parent'),
        ),
        rbac_roles=('readonly', 'builder', 'verifier'),
        cli_verb=('task', 'list'),
    ),
    _cap(
        'stigmerig_task_get',
        "mcp_core",
        'task',
        'Retrieve full details for a single task ID.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('id', 'string', required=True, description='Task ID', cli_flag='--id'),
        ),
        rbac_roles=('readonly', 'builder', 'verifier'),
        cli_verb=('task', 'get'),
    ),
    _cap(
        'stigmerig_task_claim',
        "mcp_core",
        'task',
        'Acquire an atomic CAS lease on a task.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('id', 'string', required=True, description='Task ID', cli_flag='--id'),
            _param('agent', 'string', required=True, description='Claiming agent', cli_flag='--agent'),
            _param('ttl', 'integer', description='Lease TTL seconds', cli_flag='--ttl'),
        ),
        rbac_roles=('builder',),
        cli_verb=('task', 'claim'),
        high_friction=True,
    ),
    _cap(
        'stigmerig_task_review',
        "mcp_core",
        'task',
        'Submit a claimed task for independent review.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('id', 'string', required=True, description='Task ID', cli_flag='--id'),
            _param('agent', 'string', required=True, description='Submitting agent', cli_flag='--agent'),
            _param('summary', 'string', required=True, description='Change and verification summary', cli_flag='--summary'),
            _param('verification_cmd', 'string', description='Verification command run', cli_flag='--verification-cmd'),
            _param('evidence', 'string_or_list', description='Repo-relative evidence file path(s)', cli_flag='--evidence'),
            _param('touched', 'string_or_list', description='Repo-relative touched file path(s)', cli_flag='--touched'),
            _param('check_code_health', 'boolean', description='Enforce code-health diff ratchet', cli_flag='--check-code-health'),
        ),
        rbac_roles=('builder',),
        cli_verb=('task', 'review'),
    ),
    _cap(
        'stigmerig_task_approve',
        "mcp_core",
        'task',
        'Approve a task in review as an independent verifier.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('id', 'string', required=True, description='Task ID', cli_flag='--id'),
            _param('verifier', 'string', required=True, description='Independent verifier', cli_flag='--verifier'),
            _param('evidence', 'string_or_list', description='Repo-relative evidence file path(s)', cli_flag='--evidence'),
            _param('touched', 'string_or_list', description='Repo-relative touched file path(s)', cli_flag='--touched'),
            _param('follow_up', 'string_or_list', description='Follow-up task title(s)', cli_flag='--follow-up'),
            _param('check_code_health', 'boolean', description='Enforce code-health diff ratchet', cli_flag='--check-code-health'),
        ),
        rbac_roles=('verifier',),
        cli_verb=('task', 'approve'),
        high_friction=True,
    ),
    _cap(
        'stigmerig_task_done',
        "mcp_core",
        'task',
        'Complete a task with optional verifier and evidence receipts.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('id', 'string', required=True, description='Task ID', cli_flag='--id'),
            _param('agent', 'string', required=True, description='Implementing agent', cli_flag='--agent'),
            _param('verifier', 'string', description='Independent verifier', cli_flag='--verifier'),
            _param('evidence', 'string_or_list', description='Repo-relative evidence file path(s)', cli_flag='--evidence'),
            _param('follow_up', 'string_or_list', description='Follow-up task title(s)', cli_flag='--follow-up'),
            _param('touched', 'string_or_list', description='Repo-relative touched file path(s)', cli_flag='--touched'),
            _param('check_code_health', 'boolean', description='Enforce code-health diff ratchet', cli_flag='--check-code-health'),
        ),
        rbac_roles=('admin',),
        cli_verb=('task', 'done'),
        high_friction=True,
    ),
    _cap(
        'stigmerig_task_fail',
        "mcp_core",
        'task',
        'Mark a task as blocked or failed with a reason.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('id', 'string', required=True, description='Task ID', cli_flag='--id'),
            _param('agent', 'string', required=True, description='Reporting agent', cli_flag='--agent'),
            _param('reason', 'string', required=True, description='Blocker reason', cli_flag='--reason'),
            _param('friction', 'string', description='Optional friction note', cli_flag='--friction'),
        ),
        rbac_roles=('admin',),
        cli_verb=('task', 'fail'),
    ),
    _cap(
        'stigmerig_task_cancel',
        "mcp_core",
        'task',
        'Cancel a task atomically (terminal status) with an audit reason.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('id', 'string', required=True, description='Task ID', cli_flag='--id'),
            _param('agent', 'string', required=True, description='Reporting agent', cli_flag='--agent'),
            _param('reason', 'string', required=True, description='Cancellation reason', cli_flag='--reason'),
        ),
        rbac_roles=('admin',),
        cli_verb=('task', 'cancel'),
        high_friction=True,
    ),
    _cap(
        'stigmerig_task_defer',
        "mcp_core",
        'task',
        'Defer a task back to todo with the deferred tag and an audit reason.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('id', 'string', required=True, description='Task ID', cli_flag='--id'),
            _param('agent', 'string', required=True, description='Reporting agent', cli_flag='--agent'),
            _param('reason', 'string', required=True, description='Deferral reason', cli_flag='--reason'),
        ),
        rbac_roles=('admin',),
        cli_verb=('task', 'defer'),
    ),
    _cap(
        'stigmerig_audit_log',
        "mcp_core",
        'oversight',
        'Append a WORM SHA-256 audit log entry.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('task', 'string', required=True, description='Task ID', cli_flag='--task'),
            _param('action', 'string', required=True, description='Action label', cli_flag='--action'),
            _param('agent', 'string', required=True, description='Acting agent', cli_flag='--agent'),
            _param('status', 'string', required=True, description='Verification status', cli_flag='--status'),
            _param('payload', 'string', description='Optional payload', cli_flag='--payload'),
        ),
        rbac_roles=('admin',),
        cli_verb=('audit', 'log'),
    ),
    _cap(
        'stigmerig_board_sync',
        "mcp_core",
        'task',
        'Synchronize read-only Task_Board.md from SQLite queue.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
        ),
        rbac_roles=('admin',),
        cli_verb=('board', 'sync'),
    ),
    _cap(
        'stigmerig_secrets_scan',
        "mcp_core",
        'gate',
        'Scan repo paths, staged files, or git history for secrets.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('staged', 'boolean', description='Scan git staged files', cli_flag='--staged'),
            _param('paths', 'string_list', description='Repo-relative path(s) to scan', cli_flag='--paths'),
            _param('git_history', 'integer', description='Recent commits to scan', cli_flag='--git-history'),
        ),
        rbac_roles=('builder',),
        cli_verb=('secrets', 'scan'),
    ),
    _cap(
        'stigmerig_traps_scan',
        "mcp_core",
        'gate',
        'Scan source files against active trap invariants.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('registry', 'string', description='Repo-relative trap registry JSON', cli_flag='--registry'),
            _param('include_candidates', 'boolean', description='Include candidate traps', cli_flag='--include-candidates'),
            _param('baseline', 'string', description='Repo-relative baseline JSON', cli_flag='--baseline'),
        ),
        rbac_roles=('builder',),
        cli_verb=('traps', 'scan'),
    ),
    _cap(
        'stigmerig_traps_verify_receipt',
        "mcp_core",
        'gate',
        'Validate a Hunter-Verifier AppSec receipt JSON file.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('file', 'string', required=True, description='Repo-relative receipt JSON file', cli_flag='--file'),
        ),
        rbac_roles=('admin',),
        cli_verb=('traps', 'verify-receipt'),
    ),
    _cap(
        'stigmerig_health_diff',
        "mcp_core",
        'gate',
        'Audit monotonic code health across a git diff.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('base', 'string', description='Base git ref', cli_flag='--base'),
            _param('target', 'string', description='Optional target git ref', cli_flag='--target'),
        ),
        rbac_roles=('builder',),
        cli_verb=('health', 'diff'),
    ),
    _cap(
        'stigmerig_needs_you',
        "mcp_core",
        'oversight',
        'List tasks awaiting human escalation or review verification (read-only).',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('status', 'string', description='Filter status (waiting_human, blocked, or review)', cli_flag='--status'),
            _param('parent', 'string', description='Optional parent epic ID', cli_flag='--parent'),
        ),
        rbac_roles=('admin',),
        cli_verb=('task', 'list'),
    ),
    _cap(
        'stigmerig_press',
        "mcp_core",
        'oversight',
        'Render three-tier Post, Journal, or Front Page progress digest (read-only).',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('scope', 'string', description='Digest tier (front_page, journal, post)', cli_flag='--scope'),
            _param('id', 'string', description='Optional epic or task ID', cli_flag='--id'),
            _param('format', 'string', description='Output format (json or markdown)', cli_flag='--format'),
            _param('federated', 'boolean', description='Aggregate federated Press digest across secondary rigs.', cli_flag=None),
            _param('rigs', 'string_or_list', description='Repeatable repo-relative secondary rig dirs for federated Press.', cli_flag='--federate'),
        ),
        rbac_roles=('admin',),
        cli_verb=('press',),
    ),
    _cap(
        'stigmerig_pushback_check',
        "mcp_core",
        'gate',
        'Run deterministic preflight pushback tripwires on repo-relative paths (read-only).',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('paths', 'string_or_list', required=True, description='Repo-relative paths to check', cli_flag='--paths'),
            _param('task', 'string', description='Optional task ID', cli_flag='--task'),
            _param('new_subsystem', 'boolean', description='Flag new subsystem creation', cli_flag='--new-subsystem'),
        ),
        rbac_roles=('admin',),
        cli_verb=('pushback', 'check'),
    ),
    _cap(
        'stigmerig_escalation_check',
        "mcp_core",
        'gate',
        'Check effective escalation band, CODEOWNERS owners, and fan-in drift (read-only).',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('scope', 'string', required=True, description='Repo-relative scope path', cli_flag='--scope'),
            _param('decision_class', 'string', description='Optional decision class', cli_flag='--decision-class'),
            _param('tags', 'string', description='Comma-separated task tags', cli_flag='--tags'),
            _param('fan_in', 'integer', description='Optional fan-in count override', cli_flag='--fan-in'),
        ),
        rbac_roles=('admin',),
        cli_verb=('escalation', 'check'),
    ),
    _cap(
        'stigmerig_doctor',
        "mcp_core",
        'discover',
        'Run read-only 4-chunk health triage with optional skill drift and strict mode.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('check_skills', 'boolean', description='Include read-only installed skill drift and version check', cli_flag='--check-skills'),
            _param('strict', 'boolean', description='Fail on warnings as well as critical issues', cli_flag='--strict'),
        ),
        rbac_roles=('readonly', 'auditor'),
        cli_verb=('doctor',),
    ),
    _cap(
        'stigmerig_policy_check',
        "mcp_core",
        'discover',
        'Validate rig.json policy schema and coherence fail-closed (read-only).',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('strict', 'boolean', description='Fail on warnings as well as policy violations', cli_flag='--strict'),
        ),
        rbac_roles=('readonly', 'verifier', 'auditor'),
        cli_verb=('policy', 'check'),
    ),
    _cap(
        'stigmerig_policy_diff',
        "mcp_core",
        'discover',
        'Preview additive rig.json policy profile upgrades (solo|team|enterprise) fail-closed (read-only).',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('profile', 'string', required=True, description='Target profile to preview (solo, team, or enterprise)', cli_flag='--profile', enum=('solo', 'team', 'enterprise')),
        ),
        rbac_roles=('admin',),
        cli_verb=('policy', 'diff'),
    ),
    _cap(
        'stigmerig_audit_summary',
        "mcp_core",
        'oversight',
        'Emit compact read-only audit digest without raw payloads.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('min_entries', 'integer', description='Minimum verified audit entries required (anti-truncation floor)', cli_flag='--min-entries'),
        ),
        rbac_roles=('auditor',),
        cli_verb=('audit', 'summary'),
    ),
    _cap(
        'stigmerig_audit_verify',
        "mcp_core",
        'oversight',
        'Verify WORM audit SHA-256 chain integrity, optional Merkle witness receipt, and entry floor (read-only).',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('witness', 'string', description='Optional repo-relative witness JSON receipt path to verify alongside audit.db', cli_flag='--witness'),
            _param('min_entries', 'integer', description='Minimum verified audit entries required (anti-truncation floor)', cli_flag='--min-entries'),
        ),
        rbac_roles=('verifier', 'auditor'),
        cli_verb=('audit', 'verify'),
    ),
    _cap(
        'stigmerig_nist_report',
        "mcp_core",
        'oversight',
        'Export read-only NIST AI / SP 800-218A / CAISI report with optional control assertions.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('require_control', 'string_or_list', description="Required control ID(s) that must have status 'met'", cli_flag='--require-control'),
            _param('strict', 'boolean', description="Fail closed (exit 1) if any control is not 'met'", cli_flag='--strict'),
            _param('min_entries', 'integer', description='Minimum verified audit entries required (anti-truncation floor)', cli_flag='--min-entries'),
            _param('format', 'string', description='Output format (json or markdown)', cli_flag='--format'),
        ),
        rbac_roles=('auditor',),
        cli_verb=('audit', 'report'),
    ),
    _cap(
        'stigmerig_telemetry_budget',
        "mcp_core",
        'oversight',
        'Evaluate recorded token and USD spend against rig.json budgets (read-only).',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('strict', 'boolean', description='Fail (exit 1) on budget warning/downgrade while preserving exit 2 on halt', cli_flag='--strict'),
        ),
        rbac_roles=('admin',),
        cli_verb=('telemetry', 'budget'),
    ),
    _cap(
        'stigmerig_telemetry_rbac',
        "mcp_core",
        'oversight',
        'Summarize aggregate MCP RBAC allow/deny counters without database writes (read-only).',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('strict', 'boolean', description='Fail (exit 1) when recorded deny count > 0', cli_flag='--strict'),
        ),
        rbac_roles=('auditor',),
        cli_verb=('telemetry', 'rbac'),
    ),
    _cap(
        'stigmerig_telemetry_bundle',
        "mcp_core",
        'oversight',
        'Export redacted governance evidence bundle/manifest or verify saved bundles offline (read-only).',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('manifest', 'boolean', description='Emit compact deterministic integrity manifest instead of full bundle', cli_flag='--manifest'),
            _param('verify_manifest', 'string', description='Repo-relative governance bundle manifest JSON file to verify', cli_flag='--verify-manifest'),
            _param('verify_bundle', 'string', description='Repo-relative saved governance bundle JSON file to verify offline', cli_flag='--verify-bundle'),
            _param('min_entries', 'integer', description='Minimum verified audit entries required (requires verify_bundle or verify_manifest)', cli_flag='--min-entries'),
        ),
        rbac_roles=('auditor',),
        cli_verb=('telemetry', 'bundle'),
    ),
    _cap(
        'stigmerig_telemetry_otel',
        "mcp_core",
        'oversight',
        'Export read-only OpenTelemetry GenAI and optional governance spans without file writes.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('include_governance', 'boolean', description='Include read-only stigmerig.mcp_rbac and stigmerig.audit_chain governance spans', cli_flag='--include-governance'),
        ),
        rbac_roles=('admin',),
        cli_verb=('telemetry', 'otel'),
    ),
    _cap(
        'stigmerig_telemetry_bands',
        "mcp_core",
        'oversight',
        'Evaluate Western Electric statistical control bands across task metrics without writes (read-only).',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
        ),
        rbac_roles=('auditor',),
        cli_verb=('telemetry', 'bands'),
    ),
    _cap(
        'stigmerig_telemetry_metrics',
        "mcp_core",
        'oversight',
        'Export task duration, Anti-DMV ratios, wave topology, control bands, budget, and RBAC metrics (read-only).',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
        ),
        rbac_roles=('auditor',),
        cli_verb=('telemetry', 'metrics'),
    ),
    _cap(
        'stigmerig_telemetry_friction',
        "mcp_core",
        'oversight',
        'Export active post-ship agent friction notes without archiving or disk writes (read-only).',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param('limit', 'integer', description='Maximum recent active friction entries to return (default 100)', cli_flag='--limit'),
        ),
        rbac_roles=('admin',),
        cli_verb=('telemetry', 'friction'),
    ),
)

COMPACT_ROUTER_CAPABILITIES: tuple[CapabilitySpec, ...] = (
    _cap(
        'stigmerig_discover',
        "mcp_compact",
        'discover',
        'Route discovery and policy inspection actions (guide, doctor, policy_check, policy_diff).',
        (
            _param("action", "string", required=True, description="Underlying StigmeRig action to execute.", enum=('guide', 'doctor', 'policy_check', 'policy_diff')),
            _param("rig_dir", "string", description="Optional repo-relative .stigmerig directory."),
            _param("args", "object", description="Arguments forwarded verbatim to the target action."),
        ),
    ),
    _cap(
        'stigmerig_task',
        "mcp_compact",
        'task',
        'Route task, plan, and board lifecycle actions.',
        (
            _param("action", "string", required=True, description="Underlying StigmeRig action to execute.", enum=('task_create', 'task_list', 'task_get', 'task_claim', 'task_review', 'task_approve', 'task_done', 'task_fail', 'task_cancel', 'task_defer', 'plan_phases', 'plan_advance', 'board_sync')),
            _param("rig_dir", "string", description="Optional repo-relative .stigmerig directory."),
            _param("args", "object", description="Arguments forwarded verbatim to the target action."),
        ),
    ),
    _cap(
        'stigmerig_gate',
        "mcp_compact",
        'gate',
        'Route security, trap, health, pushback, and escalation gate actions.',
        (
            _param("action", "string", required=True, description="Underlying StigmeRig action to execute.", enum=('secrets_scan', 'traps_scan', 'traps_verify_receipt', 'health_diff', 'pushback_check', 'escalation_check')),
            _param("rig_dir", "string", description="Optional repo-relative .stigmerig directory."),
            _param("args", "object", description="Arguments forwarded verbatim to the target action."),
        ),
    ),
    _cap(
        'stigmerig_oversight',
        "mcp_compact",
        'oversight',
        'Route oversight, digest, audit, NIST, and telemetry actions.',
        (
            _param("action", "string", required=True, description="Underlying StigmeRig action to execute.", enum=('needs_you', 'press', 'audit_log', 'audit_verify', 'audit_summary', 'nist_report', 'telemetry_budget', 'telemetry_rbac', 'telemetry_bundle', 'telemetry_otel', 'telemetry_bands', 'telemetry_metrics', 'telemetry_friction')),
            _param("rig_dir", "string", description="Optional repo-relative .stigmerig directory."),
            _param("args", "object", description="Arguments forwarded verbatim to the target action."),
        ),
    ),
)

COMPANION_CAPABILITIES: tuple[CapabilitySpec, ...] = (
    _cap(
        'open_stigmerig_companion',
        "mcp_companion",
        "companion",
        'Open the interactive StigmeRig companion panel.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory'),
            _param('view', 'string', enum=('needs', 'press')),
            _param('repo', 'string'),
        ),
        title='StigmeRig Companion',
        meta={'ui': {'resourceUri': 'ui://stigmerig/companion.html', 'visibility': ['model', 'app']}, 'com.google.antigravity/ui': {'entrypoints': [{'type': 'aux_pane', 'title': 'StigmeRig'}, {'type': 'global', 'title': 'StigmeRig'}]}},
    ),
    _cap(
        'companion_state',
        "mcp_companion",
        "companion",
        'Read-only companion snapshot (Needs You, summary, projects).',
        (
            _param('rig_dir', 'string'),
            _param('repo', 'string'),
            _param('ensure_ui', 'boolean'),
            _param('open_browser', 'boolean'),
            _param('restart_if_stale', 'boolean'),
        ),
        meta={'ui': {'visibility': ['app']}},
    ),
    _cap(
        'companion_resolve',
        "mcp_companion",
        "companion",
        'Resolve a Needs You item while preserving WORM Done and SoD guards.',
        (
            _param('rig_dir', 'string'),
            _param('task_id', 'string', required=True),
            _param('disposition', 'string', required=True),
            _param('rationale', 'string', required=True),
        ),
        high_friction=True,
        meta={'ui': {'visibility': ['app']}},
    ),
    _cap(
        'companion_get_context',
        "mcp_companion",
        "companion",
        'Read task Context.md safely inside the tasks directory.',
        (
            _param('rig_dir', 'string'),
            _param('task_id', 'string', required=True),
        ),
        meta={'ui': {'visibility': ['app']}},
    ),
    _cap(
        'companion_press',
        "mcp_companion",
        "companion",
        'Read-only 3-tier Press digest payload for companion reader.',
        (
            _param('rig_dir', 'string'),
            _param('scope', 'string', required=True, enum=('front_page', 'journal', 'post')),
            _param('id', 'string'),
        ),
        meta={'ui': {'visibility': ['app']}},
    ),
)

RESOURCE_CAPABILITIES_ROLES: dict[str, tuple[str, ...]] = {
    "stigmerig_resources_list": ("readonly", "builder", "verifier", "auditor", "admin"),
    "stigmerig_resources_read": ("admin",),
}

CANONICAL_ROLE_NAMES: tuple[str, ...] = ("readonly", "builder", "verifier", "auditor", "admin")


def build_canonical_role_presets() -> dict[str, frozenset[str]]:
    """Derive canonical 5-role allowlists from CORE_CAPABILITIES, COMPANION_CAPABILITIES, and resources."""
    presets: dict[str, set[str]] = {r: set() for r in CANONICAL_ROLE_NAMES}
    for cap in (*CORE_CAPABILITIES, *COMPANION_CAPABILITIES):
        presets["admin"].add(cap.name)
        for role in cap.rbac_roles:
            if role in presets:
                presets[role].add(cap.name)
    for res_name, roles in RESOURCE_CAPABILITIES_ROLES.items():
        for role in roles:
            if role in presets:
                presets[role].add(res_name)
    return {role: frozenset(names) for role, names in presets.items()}


ALL_CAPABILITIES: tuple[CapabilitySpec, ...] = (
    CORE_CAPABILITIES + COMPACT_ROUTER_CAPABILITIES + COMPANION_CAPABILITIES
)

CLI_ONLY_CAPABILITIES: tuple[CapabilitySpec, ...] = (
    _cap(
        'stigmerig_hook_pretool',
        "cli_only",
        'security',
        'Fail-closed PreToolUse hook guard evaluating stdin JSON against protected targets and airgap sentinels.',
        (
            _param('rig_dir', 'string', description='Repo-relative .stigmerig directory (default .stigmerig)'),
            _param(
                'client',
                'string',
                default='generic',
                description='Hook client dialect',
                cli_flag='--client',
                enum=('claude', 'antigravity', 'cursor', 'generic'),
            ),
            _param('json', 'boolean', default=True, description='Emit structured JSON decision', cli_flag='--json'),
        ),
        cli_verb=('hook', 'pre-tool'),
    ),
)

__all__ = [
    "ALL_CAPABILITIES",
    "CANONICAL_ROLE_NAMES",
    "CLI_ONLY_CAPABILITIES",
    "COMPANION_APP_URI",
    "COMPANION_CAPABILITIES",
    "COMPACT_ROUTER_CAPABILITIES",
    "CORE_CAPABILITIES",
    "RESOURCE_CAPABILITIES_ROLES",
    "CapabilitySpec",
    "ParamSpec",
    "build_canonical_role_presets",
    "to_compact_descriptions",
    "to_compact_router_map",
    "to_guide_summary",
    "to_mcp_tool_schema",
]
