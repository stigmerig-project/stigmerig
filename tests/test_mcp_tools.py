"""Unit tests for StigmeRig MCP tool catalog, schema safety, and argv builder."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.capabilities import CORE_CAPABILITIES  # noqa: E402
from stigmerig.mcp_tools import (  # noqa: E402
    FORBIDDEN_FLAGS,
    build_argv,
    list_tool_definitions,
)

EXPECTED_TOOLS = {
    "stigmerig_guide",
    "stigmerig_plan_phases",
    "stigmerig_plan_advance",
    "stigmerig_task_create",
    "stigmerig_task_list",
    "stigmerig_task_get",
    "stigmerig_task_claim",
    "stigmerig_task_review",
    "stigmerig_task_approve",
    "stigmerig_task_done",
    "stigmerig_task_fail",
    "stigmerig_task_cancel",
    "stigmerig_task_defer",
    "stigmerig_audit_log",
    "stigmerig_board_sync",
    "stigmerig_secrets_scan",
    "stigmerig_traps_scan",
    "stigmerig_traps_verify_receipt",
    "stigmerig_health_diff",
    "stigmerig_needs_you",
    "stigmerig_press",
    "stigmerig_pushback_check",
    "stigmerig_escalation_check",
    "stigmerig_doctor",
    "stigmerig_policy_check",
    "stigmerig_policy_diff",
    "stigmerig_audit_summary",
    "stigmerig_audit_verify",
    "stigmerig_nist_report",
    "stigmerig_telemetry_bands",
    "stigmerig_telemetry_budget",
    "stigmerig_telemetry_bundle",
    "stigmerig_telemetry_friction",
    "stigmerig_telemetry_metrics",
    "stigmerig_telemetry_otel",
    "stigmerig_telemetry_rbac",
}

JSON_TOOLS = {
    "stigmerig_guide",
    "stigmerig_plan_phases",
    "stigmerig_plan_advance",
    "stigmerig_task_claim",
    "stigmerig_task_cancel",
    "stigmerig_task_defer",
    "stigmerig_secrets_scan",
    "stigmerig_traps_scan",
    "stigmerig_traps_verify_receipt",
    "stigmerig_health_diff",
    "stigmerig_needs_you",
    "stigmerig_pushback_check",
    "stigmerig_escalation_check",
    "stigmerig_doctor",
    "stigmerig_policy_check",
    "stigmerig_policy_diff",
    "stigmerig_audit_summary",
    "stigmerig_audit_verify",
    "stigmerig_telemetry_bands",
    "stigmerig_telemetry_budget",
    "stigmerig_telemetry_bundle",
    "stigmerig_telemetry_friction",
    "stigmerig_telemetry_metrics",
    "stigmerig_telemetry_rbac",
}

MINIMAL_VALID_ARGS: dict[str, dict] = {
    "stigmerig_guide": {},
    "stigmerig_plan_phases": {"plan": "docs/plans/p1.md"},
    "stigmerig_plan_advance": {"epic": "EPIC-1", "plan": "docs/plans/p1.md"},
    "stigmerig_task_create": {"id": "TSK-1", "title": "Implement guard"},
    "stigmerig_task_list": {},
    "stigmerig_task_get": {"id": "TSK-1"},
    "stigmerig_task_claim": {"id": "TSK-1", "agent": "coder-a"},
    "stigmerig_task_review": {"id": "TSK-1", "agent": "coder-a", "summary": "Done"},
    "stigmerig_task_approve": {"id": "TSK-1", "verifier": "reviewer-b"},
    "stigmerig_task_done": {"id": "TSK-1", "agent": "coder-a"},
    "stigmerig_task_fail": {"id": "TSK-1", "agent": "coder-a", "reason": "Blocked"},
    "stigmerig_task_cancel": {"id": "TSK-1", "agent": "coder-a", "reason": "Obsolete"},
    "stigmerig_task_defer": {"id": "TSK-1", "agent": "coder-a", "reason": "Later"},
    "stigmerig_audit_log": {
        "task": "TSK-1",
        "action": "verify",
        "agent": "reviewer-b",
        "status": "pass",
    },
    "stigmerig_board_sync": {},
    "stigmerig_secrets_scan": {},
    "stigmerig_traps_scan": {},
    "stigmerig_traps_verify_receipt": {"file": ".stigmerig/receipt.json"},
    "stigmerig_health_diff": {},
    "stigmerig_needs_you": {},
    "stigmerig_press": {},
    "stigmerig_pushback_check": {"paths": "src/app.py"},
    "stigmerig_escalation_check": {"scope": "src/app.py"},
    "stigmerig_doctor": {},
    "stigmerig_policy_check": {},
    "stigmerig_policy_diff": {"profile": "solo"},
    "stigmerig_audit_summary": {},
    "stigmerig_audit_verify": {},
    "stigmerig_nist_report": {},
    "stigmerig_telemetry_bands": {},
    "stigmerig_telemetry_budget": {},
    "stigmerig_telemetry_bundle": {},
    "stigmerig_telemetry_friction": {},
    "stigmerig_telemetry_metrics": {},
    "stigmerig_telemetry_otel": {},
    "stigmerig_telemetry_rbac": {},
}

EXPECTED_SUBCOMMANDS: dict[str, list[str]] = {
    "stigmerig_guide": ["guide"],
    "stigmerig_plan_phases": ["plan", "phases"],
    "stigmerig_plan_advance": ["plan", "advance"],
    "stigmerig_task_create": ["task", "create"],
    "stigmerig_task_list": ["task", "list"],
    "stigmerig_task_get": ["task", "get"],
    "stigmerig_task_claim": ["task", "claim"],
    "stigmerig_task_review": ["task", "review"],
    "stigmerig_task_approve": ["task", "approve"],
    "stigmerig_task_done": ["task", "done"],
    "stigmerig_task_fail": ["task", "fail"],
    "stigmerig_task_cancel": ["task", "cancel"],
    "stigmerig_task_defer": ["task", "defer"],
    "stigmerig_audit_log": ["audit", "log"],
    "stigmerig_board_sync": ["board", "sync"],
    "stigmerig_secrets_scan": ["secrets", "scan"],
    "stigmerig_traps_scan": ["traps", "scan"],
    "stigmerig_traps_verify_receipt": ["traps", "verify-receipt"],
    "stigmerig_health_diff": ["health", "diff"],
    "stigmerig_needs_you": ["task", "list"],
    "stigmerig_press": ["press"],
    "stigmerig_pushback_check": ["pushback", "check"],
    "stigmerig_escalation_check": ["escalation", "check"],
    "stigmerig_doctor": ["doctor"],
    "stigmerig_policy_check": ["policy", "check"],
    "stigmerig_policy_diff": ["policy", "diff"],
    "stigmerig_audit_summary": ["audit", "summary"],
    "stigmerig_audit_verify": ["audit", "verify"],
    "stigmerig_nist_report": ["audit", "report"],
    "stigmerig_telemetry_bands": ["telemetry", "bands"],
    "stigmerig_telemetry_budget": ["telemetry", "budget"],
    "stigmerig_telemetry_bundle": ["telemetry", "bundle"],
    "stigmerig_telemetry_friction": ["telemetry", "friction"],
    "stigmerig_telemetry_metrics": ["telemetry", "metrics"],
    "stigmerig_telemetry_otel": ["telemetry", "otel"],
    "stigmerig_telemetry_rbac": ["telemetry", "rbac"],
}


def _has_pair(argv: list[str], flag: str, value: str) -> bool:
    return any(argv[i] == flag and argv[i + 1] == value for i in range(len(argv) - 1))


def test_tool_specs_and_forbidden_flags_contract() -> None:
    """CORE_CAPABILITIES exposes exact 36 tools and FORBIDDEN_FLAGS blocks privilege bypasses."""
    assert {c.name for c in CORE_CAPABILITIES} == EXPECTED_TOOLS
    assert len(CORE_CAPABILITIES) == 36
    assert FORBIDDEN_FLAGS == frozenset(
        {
            "--allow-self-approval",
            "--force-backpressure",
            "--approve-health-waiver",
            "--write-baseline",
        }
    )


def test_list_tool_definitions_structure_and_safety() -> None:
    """list_tool_definitions returns 36 valid schemas with rig_dir and no forbidden flags."""
    defs = list_tool_definitions()
    assert len(defs) == 36
    assert {d["name"] for d in defs} == EXPECTED_TOOLS

    forbidden_props = {
        "allow_self_approval",
        "force_backpressure",
        "approve_health_waiver",
        "write_baseline",
        "allow_personal",
        "raw_flags",
    }

    for tool_def in defs:
        assert isinstance(tool_def["name"], str) and tool_def["name"]
        assert isinstance(tool_def["description"], str) and tool_def["description"]
        schema = tool_def["inputSchema"]
        assert schema["type"] == "object"
        props = schema["properties"]
        assert isinstance(props, dict)
        assert "rig_dir" in props
        assert forbidden_props.isdisjoint(props.keys())
        for flag in FORBIDDEN_FLAGS:
            assert flag not in tool_def["description"]


@pytest.mark.parametrize("tool_name", sorted(EXPECTED_TOOLS))
def test_build_argv_prefix_subcommand_json_and_rig_dir_ignored(
    tmp_path: Path,
    tool_name: str,
) -> None:
    """build_argv constructs expected prefix, subcommand, --json flag, and ignores raw rig_dir."""
    resolved_rig = tmp_path / ".stigmerig"
    args = dict(MINIMAL_VALID_ARGS[tool_name])
    args["rig_dir"] = "ignored/custom/.stigmerig"

    argv = build_argv(
        tool_name,
        args,
        resolved_rig,
        python_executable="/custom/python",
    )

    subcmd = EXPECTED_SUBCOMMANDS[tool_name]
    assert argv[: 5 + len(subcmd)] == [
        "/custom/python",
        "-m",
        "stigmerig",
        "--rig-dir",
        str(resolved_rig),
        *subcmd,
    ]
    assert "ignored/custom/.stigmerig" not in argv
    assert ("--json" in argv) is (tool_name in JSON_TOOLS)
    assert FORBIDDEN_FLAGS.isdisjoint(argv)


def test_build_argv_defaults_python_executable_to_sys_executable(tmp_path: Path) -> None:
    """build_argv uses sys.executable when python_executable is omitted."""
    resolved_rig = tmp_path / ".stigmerig"
    argv = build_argv("stigmerig_task_list", {}, resolved_rig)
    assert argv[0] == sys.executable


def test_build_argv_rejects_unknown_tool_missing_required_and_unknown_args(
    tmp_path: Path,
) -> None:
    """build_argv raises KeyError on unknown tool and ValueError on bad/missing arguments."""
    resolved_rig = tmp_path / ".stigmerig"

    with pytest.raises(KeyError):
        build_argv("stigmerig_nonexistent", {}, resolved_rig)

    for tool_name, minimal in MINIMAL_VALID_ARGS.items():
        if minimal:
            with pytest.raises(ValueError):
                build_argv(tool_name, {}, resolved_rig)

    for bad_args in (
        {"id": "TSK-1", "agent": "a", "allow_self_approval": True},
        {"id": "TSK-1", "agent": "a", "raw_flags": ["--allow-personal"]},
        {"id": "TSK-1", "agent": "a", "force_backpressure": True},
        {"id": "TSK-1", "agent": "a", "unknown_extra": "x"},
    ):
        with pytest.raises(ValueError):
            build_argv("stigmerig_task_done", bad_args, resolved_rig)


def test_build_argv_session_id_only_on_approve_and_done(tmp_path: Path) -> None:
    """build_argv appends --session-id only for task_approve and task_done when provided."""
    resolved_rig = tmp_path / ".stigmerig"

    approve_argv = build_argv(
        "stigmerig_task_approve",
        {"id": "TSK-1", "verifier": "rev"},
        resolved_rig,
        session_id="sess-42",
    )
    assert _has_pair(approve_argv, "--session-id", "sess-42")

    done_argv = build_argv(
        "stigmerig_task_done",
        {"id": "TSK-1", "agent": "dev"},
        resolved_rig,
        session_id="sess-99",
    )
    assert _has_pair(done_argv, "--session-id", "sess-99")

    approve_no_sess = build_argv(
        "stigmerig_task_approve",
        {"id": "TSK-1", "verifier": "rev"},
        resolved_rig,
    )
    assert "--session-id" not in approve_no_sess

    claim_argv = build_argv(
        "stigmerig_task_claim",
        {"id": "TSK-1", "agent": "dev"},
        resolved_rig,
        session_id="sess-42",
    )
    assert "--session-id" not in claim_argv


def test_build_argv_repeatable_flags_and_paths_list(tmp_path: Path) -> None:
    """build_argv handles str and list[str] for repeatable flags and multi-value --paths."""
    resolved_rig = tmp_path / ".stigmerig"

    done_str = build_argv(
        "stigmerig_task_done",
        {
            "id": "TSK-1",
            "agent": "dev",
            "evidence": "proof.txt",
            "touched": "src/a.py",
            "follow_up": "Add docs",
        },
        resolved_rig,
    )
    assert _has_pair(done_str, "--evidence", "proof.txt")
    assert _has_pair(done_str, "--touched", "src/a.py")
    assert _has_pair(done_str, "--follow-up", "Add docs")

    done_list = build_argv(
        "stigmerig_task_done",
        {
            "id": "TSK-1",
            "agent": "dev",
            "evidence": ["p1.txt", "p2.txt"],
            "touched": ["src/a.py", "tests/test_a.py"],
            "follow_up": ["FU-1", "FU-2"],
        },
        resolved_rig,
    )
    assert _has_pair(done_list, "--evidence", "p1.txt")
    assert _has_pair(done_list, "--evidence", "p2.txt")
    assert _has_pair(done_list, "--touched", "src/a.py")
    assert _has_pair(done_list, "--touched", "tests/test_a.py")
    assert _has_pair(done_list, "--follow-up", "FU-1")
    assert _has_pair(done_list, "--follow-up", "FU-2")

    scan_argv = build_argv(
        "stigmerig_secrets_scan",
        {"paths": ["src", "tests"], "staged": True, "git_history": 5},
        resolved_rig,
    )
    idx = scan_argv.index("--paths")
    assert scan_argv[idx : idx + 3] == ["--paths", "src", "tests"]
    assert "--staged" in scan_argv
    assert _has_pair(scan_argv, "--git-history", "5")


FlagCase = tuple[str, dict, list[tuple[str, str]], list[str], list[str]]

GUIDE_PLAN_FLAG_CASES: list[FlagCase] = [
    ("stigmerig_guide", {"tier": "L1", "topic": "traps"}, [("--tier", "L1"), ("--topic", "traps")], [], []),
    ("stigmerig_plan_phases", {"plan": "docs/plans/p.md"}, [("--plan", "docs/plans/p.md")], [], []),
    (
        "stigmerig_plan_advance",
        {"epic": "EPIC-1", "plan": "docs/plans/p.md", "phase": "2", "author": "lead", "dry_run": True},
        [("--epic", "EPIC-1"), ("--plan", "docs/plans/p.md"), ("--phase", "2"), ("--author", "lead")],
        ["--dry-run"],
        [],
    ),
    (
        "stigmerig_plan_advance",
        {"epic": "EPIC-1", "plan": "docs/plans/p.md", "dry_run": False},
        [("--epic", "EPIC-1"), ("--plan", "docs/plans/p.md")],
        [],
        ["--dry-run"],
    ),
]

TASK_LIFECYCLE_FLAG_CASES: list[FlagCase] = [
    (
        "stigmerig_task_create",
        {
            "id": "TSK-10",
            "title": "New task",
            "parent": "EPIC-1",
            "tags": "mcp,security",
            "author": "orch",
            "archetype": "unit_tester",
            "priority": 10,
        },
        [
            ("--id", "TSK-10"),
            ("--title", "New task"),
            ("--parent", "EPIC-1"),
            ("--tags", "mcp,security"),
            ("--author", "orch"),
            ("--archetype", "unit_tester"),
            ("--priority", "10"),
        ],
        [],
        [],
    ),
    ("stigmerig_task_list", {"status": "todo", "parent": "EPIC-1"}, [("--status", "todo"), ("--parent", "EPIC-1")], [], []),
    ("stigmerig_task_get", {"id": "TSK-10"}, [("--id", "TSK-10")], [], []),
    ("stigmerig_task_claim", {"id": "TSK-10", "agent": "a1", "ttl": 900}, [("--id", "TSK-10"), ("--agent", "a1"), ("--ttl", "900")], [], []),
    (
        "stigmerig_task_review",
        {
            "id": "TSK-10",
            "agent": "a1",
            "summary": "Tests pass",
            "verification_cmd": "pytest",
            "evidence": "log.txt",
            "touched": "src/x.py",
            "check_code_health": True,
        },
        [
            ("--id", "TSK-10"),
            ("--agent", "a1"),
            ("--summary", "Tests pass"),
            ("--verification-cmd", "pytest"),
            ("--evidence", "log.txt"),
            ("--touched", "src/x.py"),
        ],
        ["--check-code-health"],
        [],
    ),
    (
        "stigmerig_task_approve",
        {
            "id": "TSK-10",
            "verifier": "v1",
            "evidence": "ev.txt",
            "touched": "src/x.py",
            "follow_up": "Cleanup",
            "check_code_health": True,
        },
        [
            ("--id", "TSK-10"),
            ("--verifier", "v1"),
            ("--evidence", "ev.txt"),
            ("--touched", "src/x.py"),
            ("--follow-up", "Cleanup"),
        ],
        ["--check-code-health"],
        [],
    ),
    (
        "stigmerig_task_done",
        {"id": "TSK-10", "agent": "a1", "verifier": "v1", "check_code_health": False},
        [("--id", "TSK-10"), ("--agent", "a1"), ("--verifier", "v1")],
        [],
        ["--check-code-health"],
    ),
    (
        "stigmerig_task_fail",
        {"id": "TSK-10", "agent": "a1", "reason": "Blocked", "friction": "slow"},
        [("--id", "TSK-10"), ("--agent", "a1"), ("--reason", "Blocked"), ("--friction", "slow")],
        [],
        [],
    ),
]

AUDIT_GATE_FLAG_CASES: list[FlagCase] = [
    (
        "stigmerig_audit_log",
        {"task": "TSK-10", "action": "scan", "agent": "a1", "status": "ok", "payload": "p"},
        [("--task", "TSK-10"), ("--action", "scan"), ("--agent", "a1"), ("--status", "ok"), ("--payload", "p")],
        [],
        [],
    ),
    (
        "stigmerig_traps_scan",
        {"registry": "traps.json", "include_candidates": True, "baseline": "base.json"},
        [("--registry", "traps.json"), ("--baseline", "base.json")],
        ["--include-candidates"],
        [],
    ),
    ("stigmerig_traps_verify_receipt", {"file": "r.json"}, [("--file", "r.json")], [], []),
    ("stigmerig_health_diff", {"base": "HEAD~1", "target": "HEAD"}, [("--base", "HEAD~1"), ("--target", "HEAD")], [], []),
]


def _assert_flag_case(rig: Path, case: FlagCase) -> None:
    tool_name, args, expected_pairs, present_flags, absent_flags = case
    argv = build_argv(tool_name, args, rig)
    for flag, value in expected_pairs:
        assert _has_pair(argv, flag, value)
    for flag in present_flags:
        assert flag in argv
    for flag in absent_flags:
        assert flag not in argv


@pytest.mark.parametrize("case", GUIDE_PLAN_FLAG_CASES)
def test_build_argv_guide_and_plan_flag_mappings(tmp_path: Path, case: FlagCase) -> None:
    """build_argv maps Guide and Plan arguments to exact CLI flags."""
    _assert_flag_case(tmp_path / ".stigmerig", case)


@pytest.mark.parametrize("case", TASK_LIFECYCLE_FLAG_CASES)
def test_build_argv_task_lifecycle_flag_mappings(tmp_path: Path, case: FlagCase) -> None:
    """build_argv maps Task lifecycle arguments to exact CLI flags."""
    _assert_flag_case(tmp_path / ".stigmerig", case)


@pytest.mark.parametrize("case", AUDIT_GATE_FLAG_CASES)
def test_build_argv_audit_and_gate_flag_mappings(tmp_path: Path, case: FlagCase) -> None:
    """build_argv maps Audit and Gate arguments to exact CLI flags."""
    _assert_flag_case(tmp_path / ".stigmerig", case)


def test_v030_s2_01_rejects_leading_dash_in_paths_and_repeatable_fields(tmp_path: Path) -> None:
    """V030-S2-01: reject leading '-' in multi_value paths, repeatable fields, and path fields."""
    resolved_rig = tmp_path / ".stigmerig"

    with pytest.raises(ValueError, match="cannot start with '-'"):
        build_argv(
            "stigmerig_secrets_scan",
            {"paths": ["README.md", "--root=/etc"]},
            resolved_rig,
        )

    for field in ("touched", "follow_up", "evidence"):
        with pytest.raises(ValueError, match="cannot start with '-'"):
            build_argv(
                "stigmerig_task_approve",
                {"id": "TSK-1", "verifier": "rev", field: ["ok.txt", " --inject"]},
                resolved_rig,
            )

    with pytest.raises(ValueError, match="cannot start with '-'"):
        build_argv(
            "stigmerig_task_done",
            {"id": "TSK-1", "agent": "dev", "touched": "-bad-flag"},
            resolved_rig,
        )

    with pytest.raises(ValueError, match="cannot start with '-'"):
        build_argv(
            "stigmerig_plan_phases",
            {"plan": "--evil"},
            resolved_rig,
        )


def test_v030_s2_01_single_value_leading_dash_uses_equals_syntax(tmp_path: Path) -> None:
    """V030-S2-01: emit single-value string options starting with '-' as '--flag=value'."""
    resolved_rig = tmp_path / ".stigmerig"

    review_argv = build_argv(
        "stigmerig_task_review",
        {"id": "TSK-1", "agent": "dev", "summary": "- leading dash"},
        resolved_rig,
    )
    assert "--summary=- leading dash" in review_argv
    assert "--summary" not in review_argv

    fail_argv = build_argv(
        "stigmerig_task_fail",
        {"id": "TSK-1", "agent": "dev", "reason": "- dash"},
        resolved_rig,
    )
    assert "--reason=- dash" in fail_argv
    assert "--reason" not in fail_argv


def test_v030_s2_01_secrets_scan_binds_root_without_double_dash_before_paths(tmp_path: Path) -> None:
    """V030-S2-01: stigmerig_secrets_scan binds --root explicitly and omits '--' before --paths."""
    resolved_rig = (tmp_path / "repo" / ".stigmerig").resolve()
    argv = build_argv(
        "stigmerig_secrets_scan",
        {"paths": ["src", "tests/test_a.py"], "staged": True},
        resolved_rig,
    )
    assert "--" not in argv
    assert _has_pair(argv, "--root", str(resolved_rig.parent))
    idx = argv.index("--paths")
    assert argv[idx : idx + 3] == ["--paths", "src", "tests/test_a.py"]
    assert "--json" in argv
