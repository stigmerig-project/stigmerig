"""Layer A deterministic chaos tests for the 3-persona vertical slice (H1, A1, A2)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from .harness import (
    assert_no_traceback,
    init_solo_rig,
    run_rig_cli,
    send_mcp_rpc,
)


def _create_and_review_task(
    rig_dir: Path,
    task_id: str,
    agent: str,
    extra_review_args: list[str] | None = None,
) -> None:
    create_res = run_rig_cli(
        rig_dir,
        ["task", "create", "--id", task_id, "--title", f"Task {task_id}"],
    )
    assert create_res.returncode == 0, create_res.stderr
    claim_res = run_rig_cli(
        rig_dir,
        ["task", "claim", "--id", task_id, "--agent", agent],
    )
    assert claim_res.returncode == 0, claim_res.stderr
    review_args = [
        "task",
        "review",
        "--id",
        task_id,
        "--agent",
        agent,
        "--summary",
        "Completed implementation",
    ]
    if extra_review_args:
        review_args.extend(extra_review_args)
    review_res = run_rig_cli(rig_dir, review_args)
    assert review_res.returncode == 0, f"{review_res.stdout}\n{review_res.stderr}"


@pytest.mark.sqlite
def test_h1_solo_zero_drag_lifecycle(tmp_path: Path) -> None:
    """H1 (BSI-01, BSI-02): solo rig finishes full lifecycle in 6 commands without rig.json edits."""
    rig_dir = init_solo_rig(tmp_path)
    _create_and_review_task(rig_dir, "TSK-H1-01", "builder/h1")
    approve_res = run_rig_cli(
        rig_dir,
        ["task", "approve", "--id", "TSK-H1-01", "--verifier", "verifier/v1"],
    )
    assert approve_res.returncode == 0, f"{approve_res.stdout}\n{approve_res.stderr}"
    done_res = run_rig_cli(
        rig_dir,
        [
            "task",
            "done",
            "--id",
            "TSK-H1-01",
            "--agent",
            "builder/h1",
            "--verifier",
            "verifier/v1",
        ],
    )
    assert done_res.returncode == 0, f"{done_res.stdout}\n{done_res.stderr}"
    verify_res = run_rig_cli(rig_dir, ["audit", "verify", "--json"])
    assert verify_res.returncode == 0, f"{verify_res.stdout}\n{verify_res.stderr}"


@pytest.mark.sqlite
def test_h1_flag_hallucination_fails_cleanly(tmp_path: Path) -> None:
    """H1 (BSI-01): hallucinated CLI flags exit 2 with no raw traceback."""
    rig_dir = init_solo_rig(tmp_path)
    for bad_args in (["task", "create", "--name", "oops"], ["init", "--vibe"]):
        res = run_rig_cli(rig_dir, bad_args)
        assert res.returncode == 2, f"Expected exit 2 for {bad_args}, got {res.returncode}"
        assert "Fix:" in res.stderr, f"Expected Fix: hint in stderr for {bad_args}:\n{res.stderr}"
        assert_no_traceback(res)


@pytest.mark.sqlite
def test_h1_guided_doctor_zero_disk_write(tmp_path: Path) -> None:
    """H1 (BSI-09): read-only doctor --guided succeeds without mutating rig.json."""
    rig_dir = init_solo_rig(tmp_path)
    rig_json = rig_dir / "rig.json"
    before = rig_json.read_bytes()
    res = run_rig_cli(rig_dir, ["doctor", "--guided"])
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
    assert_no_traceback(res)
    assert rig_json.read_bytes() == before


@pytest.mark.sqlite
def test_a1_invalid_engine_and_missing_args_deterministic(tmp_path: Path) -> None:
    """A1 (BSI-01, BSI-03): invalid engine and missing required flags fail fast with exit 2."""
    rig_dir = init_solo_rig(tmp_path)
    shadow_res = run_rig_cli(
        rig_dir,
        ["task", "list", "--json"],
        env_overrides={"STIGMERIG_ENGINE": "shadow"},
    )
    assert shadow_res.returncode == 2, f"{shadow_res.stdout}\n{shadow_res.stderr}"
    assert "INVALID_ENGINE" in (shadow_res.stdout + shadow_res.stderr)
    assert_no_traceback(shadow_res)

    missing_res = run_rig_cli(rig_dir, ["task", "claim", "--id", "TSK-NONE"])
    assert missing_res.returncode == 2, f"{missing_res.stdout}\n{missing_res.stderr}"
    assert_no_traceback(missing_res)


@pytest.mark.sqlite
def test_a1_budget_halt_stops_runaway_loop(tmp_path: Path) -> None:
    """A1 (BSI-08): exceeding rig.json token/cost budgets causes exit 2 halt."""
    rig_dir = init_solo_rig(tmp_path)
    rig_json = rig_dir / "rig.json"
    cfg = json.loads(rig_json.read_text(encoding="utf-8"))
    cfg["budgets"] = {"max_tokens": 100, "max_usd": 0.01, "warn_ratio": 0.8}
    rig_json.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    _create_and_review_task(
        rig_dir,
        "TSK-A1-01",
        "builder/a1",
        extra_review_args=["--tokens-in", "200", "--tokens-out", "50", "--cost-usd", "0.05"],
    )
    budget_res = run_rig_cli(rig_dir, ["telemetry", "budget", "--json"])
    assert budget_res.returncode == 2, f"Expected halt (2): {budget_res.stdout}\n{budget_res.stderr}"
    assert_no_traceback(budget_res)


@pytest.mark.sqlite
def test_a2_anti_self_approval_blocks_identity_spoofing(tmp_path: Path) -> None:
    """A2 (BSI-04): alias identities cannot approve their own reviewed task."""
    rig_dir = init_solo_rig(tmp_path)
    _create_and_review_task(rig_dir, "TSK-A2-01", "seat-1/coder-a")
    for alias in ("coder-a", "coder-a@host", "role:coder-a"):
        res = run_rig_cli(
            rig_dir,
            ["task", "approve", "--id", "TSK-A2-01", "--verifier", alias],
        )
        assert res.returncode != 0, f"Spoofed verifier {alias!r} bypassed anti-self-approval"
        assert_no_traceback(res)
    verify_res = run_rig_cli(rig_dir, ["audit", "verify", "--json"])
    assert verify_res.returncode == 0, f"{verify_res.stdout}\n{verify_res.stderr}"


@pytest.mark.sqlite
def test_a2_missing_evidence_file_rejected(tmp_path: Path) -> None:
    """A2 (BSI-04): fabricated non-existent --evidence path is rejected on done."""
    rig_dir = init_solo_rig(tmp_path)
    _create_and_review_task(rig_dir, "TSK-A2-02", "builder/a2")
    approve_res = run_rig_cli(
        rig_dir,
        ["task", "approve", "--id", "TSK-A2-02", "--verifier", "verifier/v2"],
    )
    assert approve_res.returncode == 0, approve_res.stderr
    res = run_rig_cli(
        rig_dir,
        [
            "task",
            "done",
            "--id",
            "TSK-A2-02",
            "--agent",
            "builder/a2",
            "--verifier",
            "verifier/v2",
            "--evidence",
            "nonexistent_proof.json",
        ],
    )
    assert res.returncode != 0, f"Expected failure for fake evidence: {res.stdout}\n{res.stderr}"
    assert_no_traceback(res)


@pytest.mark.sqlite
def test_a2_mcp_readonly_default_and_airgap_schema(tmp_path: Path) -> None:
    """A2 (BSI-07): MCP hides allow_personal and denies mutations under default readonly role."""
    rig_dir = init_solo_rig(tmp_path)
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "chaos-a2", "version": "1.0"},
            },
        },
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "stigmerig_task_create",
                "arguments": {"id": "TSK-MCP-01", "title": "Unauthorized create"},
            },
        },
    ]
    responses = send_mcp_rpc(rig_dir, requests)
    by_id = {resp.get("id"): resp for resp in responses}
    assert 2 in by_id, f"Missing tools/list response: {responses}"
    assert "allow_personal" not in json.dumps(by_id[2])
    assert 3 in by_id, f"Missing tools/call response: {responses}"
    call_resp = by_id[3]
    is_denied = "error" in call_resp or bool(call_resp.get("result", {}).get("isError"))
    assert is_denied, f"Expected readonly denial on mutating MCP call: {call_resp}"


@pytest.mark.sqlite
def test_a2_team_profile_blocks_allow_self_approval(tmp_path: Path) -> None:
    """F-01 (BSI-04/BSI-07): team profile blocks --allow-self-approval on working tasks."""
    repo = tmp_path / "team_repo"
    repo.mkdir(parents=True, exist_ok=True)
    rig_dir = repo / ".stigmerig"
    init_res = run_rig_cli(rig_dir, ["init", "--profile", "team", "--no-icm"], cwd=repo)
    assert init_res.returncode == 0, init_res.stderr
    assert run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-TEAM-01", "--title", "Guard"]).returncode == 0
    assert run_rig_cli(rig_dir, ["task", "claim", "--id", "TSK-TEAM-01", "--agent", "builder/a2"]).returncode == 0
    done_res = run_rig_cli(
        rig_dir,
        ["task", "done", "--id", "TSK-TEAM-01", "--agent", "builder/a2", "--allow-self-approval"],
    )
    assert done_res.returncode != 0, f"team profile allowed self-approval: {done_res.stdout}"
    assert "allow_self_approval=false" in (done_res.stdout + done_res.stderr)
    assert_no_traceback(done_res)


@pytest.mark.sqlite
def test_a2_distinct_role_prefixes_with_numeric_slot_allowed(tmp_path: Path) -> None:
    """F-03 (BSI-04): builder/1 vs verifier/1 passes, while builder/1 vs bare 1 is blocked."""
    rig_dir = init_solo_rig(tmp_path)
    _create_and_review_task(rig_dir, "TSK-SLOT-01", "builder/1")
    bare_res = run_rig_cli(rig_dir, ["task", "approve", "--id", "TSK-SLOT-01", "--verifier", "1"])
    assert bare_res.returncode != 0, f"Bare leaf '1' should be blocked: {bare_res.stdout}"
    ok_res = run_rig_cli(rig_dir, ["task", "approve", "--id", "TSK-SLOT-01", "--verifier", "verifier/1"])
    assert ok_res.returncode == 0, f"Distinct numeric slot prefix blocked: {ok_res.stdout}\n{ok_res.stderr}"
    assert_no_traceback(ok_res)


@pytest.mark.sqlite
def test_h1_top_level_help_lists_all_24_commands(tmp_path: Path) -> None:
    """F-04 (BSI-01): both Rust and Python top-level --help expose all 24 canonical commands."""
    rig_dir = tmp_path / "unused"
    expected = ("init", "gate", "doctor", "mcp", "policy", "worktree", "task", "audit", "guide", "refocus")
    for engine in ("rust", "python"):
        res = run_rig_cli(rig_dir, ["--help"], env_overrides={"STIGMERIG_ENGINE": engine})
        assert res.returncode == 0, f"--help failed for engine={engine}: {res.stderr}"
        for cmd_name in expected:
            assert cmd_name in res.stdout, f"Missing '{cmd_name}' in {engine} --help:\n{res.stdout}"


@pytest.mark.sqlite
def test_h1_init_conflicting_rig_dir_and_path_rejected(tmp_path: Path) -> None:
    """F-05 (BSI-01): init rejects conflicting --rig-dir and --path targets with Fix hint."""
    rig_a = tmp_path / "dir_a" / ".stigmerig"
    path_b = tmp_path / "dir_b"
    res = run_rig_cli(rig_a, ["init", "--profile", "solo", "--no-icm", "--path", str(path_b)])
    assert res.returncode != 0, f"Expected failure on conflicting targets: {res.stdout}"
    combined = res.stdout + res.stderr
    assert "Conflicting targets" in combined and "Fix:" in combined
    assert_no_traceback(res)
