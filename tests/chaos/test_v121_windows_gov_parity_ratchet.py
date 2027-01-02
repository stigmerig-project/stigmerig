"""Layer A dual-engine chaos ratchets for v1.2.1 Windows, governance, and parity."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from .harness import (
    assert_no_traceback,
    init_git_rig,
    run_git,
    run_rig_cli,
    send_mcp_rpc,
)

ENGINES = ("rust", "python")


def _engine_env(engine: str) -> dict[str, str]:
    return {"STIGMERIG_ENGINE": engine}


def _create_claim_review(
    rig_dir: Path,
    task_id: str,
    env: dict[str, str],
    *,
    tags: str | None = None,
    paths: str | None = None,
) -> None:
    create_cmd = ["task", "create", "--id", task_id, "--title", f"Task {task_id}"]
    if tags:
        create_cmd.extend(["--tags", tags])
    assert run_rig_cli(rig_dir, create_cmd, env_overrides=env).returncode == 0
    claim_cmd = ["task", "claim", "--id", task_id, "--agent", "builder/v121"]
    if paths:
        claim_cmd.extend(["--paths", paths])
    assert run_rig_cli(rig_dir, claim_cmd, env_overrides=env).returncode == 0
    rev_cmd = ["task", "review", "--id", task_id, "--agent", "builder/v121", "--summary", "Ready"]
    assert run_rig_cli(rig_dir, rev_cmd, env_overrides=env).returncode == 0


def _write_receipt(repo: Path, name: str, payload: dict[str, Any]) -> Path:
    path = repo / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _head_sha(repo: Path) -> str:
    res = run_git(repo, ["rev-parse", "HEAD"])
    assert res.returncode == 0, res.stderr
    return res.stdout.strip()


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.skipif(sys.platform != "win32", reason="Windows NTFS junction test")
@pytest.mark.parametrize("engine", ENGINES)
def test_win01_junction_outside_repo_not_scanned_by_gate(
    tmp_path: Path, engine: str
) -> None:
    """WIN-01: gate --changed --json must not follow a Windows junction outside repo."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    outside = tmp_path / "outside_dir"
    outside.mkdir(parents=True, exist_ok=True)
    secret_file = outside / "outside_secret.py"
    secret_file.write_text("def leak():\n    try:\n        return 1\n    except Exception:\n        pass\n", encoding="utf-8")
    junction = repo / "linked_outside"
    mk = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert mk.returncode == 0, f"mklink failed: {mk.stdout}\n{mk.stderr}"
    try:
        assert run_rig_cli(rig_dir, ["traps", "seed", "--pack", "python"], env_overrides=_engine_env(engine), cwd=repo).returncode == 0
        res = run_rig_cli(rig_dir, ["gate", "--changed", "--json"], env_overrides=_engine_env(engine), cwd=repo)
        assert_no_traceback(res)
        assert "outside_secret.py" not in res.stdout, f"Junction escaped repo: {res.stdout}"
        assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
    finally:
        subprocess.run(["cmd", "/c", "rmdir", str(junction)], capture_output=True, check=False)


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_win02_unicode_staged_file_scanned_by_gate_and_traps(
    tmp_path: Path, engine: str
) -> None:
    """WIN-02: staged Unicode path is scanned by gate --staged and traps scan --staged."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    assert run_git(repo, ["config", "core.quotePath", "true"]).returncode == 0
    uni_dir = repo / "café naïve dir"
    uni_dir.mkdir(parents=True, exist_ok=True)
    uni_file = uni_dir / "módulo José.py"
    fake_key = "AKIA" + "1111222233334444"
    uni_file.write_text(
        f'KEY = "{fake_key}"\ndef f():\n    try:\n        return 1\n    except Exception:\n        pass\n',
        encoding="utf-8",
    )
    assert run_git(repo, ["add", "café naïve dir/módulo José.py"]).returncode == 0
    diff_z = subprocess.run(["git", "diff", "--cached", "--name-only", "-z"], cwd=str(repo), capture_output=True, check=False)
    assert b"caf\xc3\xa9 na\xc3\xafve dir/m\xc3\xb3dulo Jos\xc3\xa9.py\x00" in diff_z.stdout
    env = _engine_env(engine)
    gate_res = run_rig_cli(rig_dir, ["gate", "--staged", "--json"], env_overrides=env, cwd=repo)
    assert_no_traceback(gate_res)
    assert gate_res.returncode == 1, f"{gate_res.stdout}\n{gate_res.stderr}"
    assert isinstance(gate_res.json_payload, dict) and gate_res.json_payload.get("scanned_files", 0) >= 1
    assert run_rig_cli(rig_dir, ["traps", "seed", "--pack", "python"], env_overrides=env, cwd=repo).returncode == 0
    traps_res = run_rig_cli(rig_dir, ["traps", "scan", "--staged", "--json"], env_overrides=env, cwd=repo)
    assert_no_traceback(traps_res)
    assert traps_res.returncode == 1, f"{traps_res.stdout}\n{traps_res.stderr}"
    assert isinstance(traps_res.json_payload, dict) and traps_res.json_payload.get("scanned_files", 0) >= 1


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_drift01_task_review_text_logs_scope_drift(
    tmp_path: Path, engine: str
) -> None:
    """DRIFT-01: text-mode task review without --touched detects untracked scope drift."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    env = _engine_env(engine)
    assert run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-DRIFT-1", "--title", "Drift check"], env_overrides=env).returncode == 0
    assert run_rig_cli(rig_dir, ["task", "claim", "--id", "TSK-DRIFT-1", "--agent", "builder/d1", "--paths", "src/claimed/**"], env_overrides=env).returncode == 0
    unclaimed = repo / "src" / "unclaimed.py"
    unclaimed.parent.mkdir(parents=True, exist_ok=True)
    unclaimed.write_text("x = 1\n", encoding="utf-8")
    rev = run_rig_cli(rig_dir, ["task", "review", "--id", "TSK-DRIFT-1", "--agent", "builder/d1", "--summary", "Done"], env_overrides=env, cwd=repo)
    assert_no_traceback(rev)
    assert rev.returncode == 0, f"{rev.stdout}\n{rev.stderr}"
    conn = sqlite3.connect(str(rig_dir / "audit.db"))
    try:
        rows = conn.execute("SELECT action FROM audit_log WHERE task_id = ?", ("TSK-DRIFT-1",)).fetchall()
    finally:
        conn.close()
    actions = [r[0] for r in rows]
    assert "task_scope_drift" in actions, f"Missing task_scope_drift in {actions}"


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_collat01_gate_changed_auto_binds_sole_working_task(
    tmp_path: Path, engine: str
) -> None:
    """COLLAT-01: gate --changed --json without --task emits collateral_edit_warn."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    core = repo / "lib_core.py"
    core.write_text("def compute_score(x):\n    return x + 1\n", encoding="utf-8")
    for idx in range(1, 5):
        (repo / f"caller_{idx}.py").write_text(f"from lib_core import compute_score\nVAL_{idx} = compute_score({idx})\n", encoding="utf-8")
    assert run_git(repo, ["add", "."]).returncode == 0
    assert run_git(repo, ["commit", "-m", "feat: add core and callers"]).returncode == 0
    env = _engine_env(engine)
    assert run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-COL-1", "--title", "Collateral"], env_overrides=env).returncode == 0
    assert run_rig_cli(rig_dir, ["task", "claim", "--id", "TSK-COL-1", "--agent", "builder/c1", "--paths", "src/claimed/**"], env_overrides=env).returncode == 0
    core.write_text("def compute_score(x, scale=1):\n    return x * scale\n", encoding="utf-8")
    res = run_rig_cli(rig_dir, ["gate", "--changed", "--json"], env_overrides=env, cwd=repo)
    assert_no_traceback(res)
    assert isinstance(res.json_payload, dict), f"Expected JSON: {res.stdout}"
    warns = res.json_payload.get("collateral_edit_warn")
    assert isinstance(warns, list) and len(warns) >= 1, f"Missing collateral_edit_warn: {res.json_payload}"


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_gov01_gate_receipt_rejects_false_stale_and_cached(
    tmp_path: Path, engine: str
) -> None:
    """GOV-01: task approve rejects false booleans, stale head_sha, and source=cache receipts."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    env = _engine_env(engine)
    sha = _head_sha(repo)
    cases = [
        ("TSK-GOV-F", "r_false.json", {"secrets": True, "traps": False, "health_diff": True, "test_lock": True, "head_sha": sha}),
        ("TSK-GOV-S", "r_stale.json", {"secrets": True, "traps": True, "health_diff": True, "test_lock": True, "head_sha": "0000000"}),
        ("TSK-GOV-C", "r_cache.json", {"secrets": True, "traps": True, "health_diff": True, "test_lock": True, "head_sha": sha, "source": "cache"}),
    ]
    ev = repo / "ev.txt"
    ev.write_text("verified\n", encoding="utf-8")
    for tid, rname, payload in cases:
        _create_claim_review(rig_dir, tid, env)
        rcpt = _write_receipt(repo, rname, payload)
        res = run_rig_cli(
            rig_dir,
            ["task", "approve", "--id", tid, "--verifier", "verifier/g1", "--evidence", str(ev), "--gate-receipt", str(rcpt)],
            env_overrides=env,
            cwd=repo,
        )
        assert_no_traceback(res)
        assert res.returncode != 0, f"Receipt {rname} unexpectedly accepted: {res.stdout}"


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_gov01_team_security_tag_requires_evidence(
    tmp_path: Path, engine: str
) -> None:
    """GOV-01: team profile task approve on security-tagged task fails without --evidence."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    env = _engine_env(engine)
    _create_claim_review(rig_dir, "TSK-GOV-SEC", env, tags="security")
    res = run_rig_cli(rig_dir, ["task", "approve", "--id", "TSK-GOV-SEC", "--verifier", "verifier/g2"], env_overrides=env, cwd=repo)
    assert_no_traceback(res)
    assert res.returncode != 0, f"Security task approved without evidence: {res.stdout}"


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_gov01_reserved_hook_audit_action_denied_cli_and_mcp(
    tmp_path: Path, engine: str
) -> None:
    """GOV-01: manual audit log --action hook_pretool_denied fails via CLI and MCP."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    env = _engine_env(engine)
    cli_res = run_rig_cli(
        rig_dir,
        ["audit", "log", "--task", "TSK-1", "--action", "hook_pretool_denied", "--agent", "spoof", "--status", "ok"],
        env_overrides=env,
        cwd=repo,
    )
    assert_no_traceback(cli_res)
    assert cli_res.returncode != 0, f"CLI allowed reserved hook_* audit action: {cli_res.stdout}"
    mcp_res = send_mcp_rpc(
        rig_dir,
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "gov", "version": "1.0"}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "stigmerig_audit_log", "arguments": {"task": "TSK-1", "action": "hook_pretool_denied", "agent": "spoof", "status": "ok"}}},
        ],
        env_overrides=env,
    )
    assert len(mcp_res) >= 2, f"Missing MCP response: {mcp_res}"
    call_resp = mcp_res[1]
    is_denied = ("error" in call_resp) or bool((call_resp.get("result") or {}).get("isError"))
    assert is_denied, f"MCP allowed reserved hook_* audit action: {call_resp}"


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_gov01_traps_dismiss_requires_nonempty_reason(
    tmp_path: Path, engine: str
) -> None:
    """GOV-01: traps dismiss without --reason or with whitespace-only --reason must fail."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    env = _engine_env(engine)
    assert run_rig_cli(rig_dir, ["traps", "seed", "--pack", "appsec"], env_overrides=env, cwd=repo).returncode == 0
    for extra in ([], ["--reason", "   "]):
        res = run_rig_cli(rig_dir, ["traps", "dismiss", "--id", "TRAP-APP-001", *extra], env_overrides=env, cwd=repo)
        assert_no_traceback(res)
        assert res.returncode != 0, f"traps dismiss unexpectedly succeeded ({extra}): {res.stdout}"


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_schema01_guide_topics_and_help_parity(
    tmp_path: Path, engine: str
) -> None:
    """SCHEMA-01: guide --json returns 24 topics and top-level --help lists hook."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    env = _engine_env(engine)
    guide_res = run_rig_cli(rig_dir, ["guide", "--json"], env_overrides=env, cwd=repo)
    assert_no_traceback(guide_res)
    assert guide_res.returncode == 0, f"{guide_res.stdout}\n{guide_res.stderr}"
    topics = (guide_res.json_payload or {}).get("topics")
    assert isinstance(topics, list) and len(topics) == 24, f"Expected 24 topics, got {len(topics or [])}"
    help_res = subprocess.run(
        [sys.executable, "-m", "stigmerig", "--help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env={**os.environ, **env},
        cwd=str(repo),
        check=False,
    )
    assert help_res.returncode == 0
    assert "hook" in help_res.stdout, f"Top-level --help missing 'hook' on {engine}"


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_schema01_task_get_claimed_paths_and_posix_slashes(
    tmp_path: Path, engine: str
) -> None:
    """SCHEMA-01: task claim normalizes backslashes and task get includes claimed_paths_json."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    env = _engine_env(engine)
    assert run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-SCH-1", "--title", "Paths"], env_overrides=env).returncode == 0
    claim_res = run_rig_cli(
        rig_dir,
        ["task", "claim", "--id", "TSK-SCH-1", "--agent", "builder/s1", "--paths", r"src\win\**", "--json"],
        env_overrides=env,
        cwd=repo,
    )
    assert_no_traceback(claim_res)
    assert claim_res.returncode == 0, f"{claim_res.stdout}\n{claim_res.stderr}"
    assert "src/win/**" in claim_res.stdout, f"Backslashes not normalized in claim: {claim_res.stdout}"
    get_res = run_rig_cli(rig_dir, ["task", "get", "--id", "TSK-SCH-1", "--json"], env_overrides=env, cwd=repo)
    assert_no_traceback(get_res)
    assert get_res.returncode == 0, f"{get_res.stdout}\n{get_res.stderr}"
    payload = get_res.json_payload
    assert isinstance(payload, dict) and "claimed_paths_json" in payload, f"Missing claimed_paths_json: {payload}"
    assert "src/win/**" in str(payload["claimed_paths_json"])


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_cwd01_relative_rig_dir_and_missing_subcommands(
    tmp_path: Path, engine: str
) -> None:
    """CWD-01: CWD drift and missing subcommands emit Fix: hints without raw SQLite errors."""
    repo, _rig_dir = init_git_rig(tmp_path, profile="team")
    nested = repo / "src" / "core"
    nested.mkdir(parents=True, exist_ok=True)
    env = _engine_env(engine)
    cwd_res = run_rig_cli(Path(".stigmerig"), ["task", "list"], env_overrides=env, cwd=nested)
    assert_no_traceback(cwd_res)
    assert cwd_res.returncode != 0
    combined = f"{cwd_res.stdout}\n{cwd_res.stderr}"
    assert "open_readonly" not in combined, f"Leaked raw SQLite error: {combined}"
    assert "Fix:" in combined or "not initialized" in combined.lower(), f"Missing actionable hint: {combined}"
    for cmd in ("version", "policy"):
        sub_res = subprocess.run(
            [sys.executable, "-m", "stigmerig", cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env={**os.environ, **env},
            cwd=str(repo),
            check=False,
        )
        assert sub_res.returncode != 0
        assert "Fix:" in sub_res.stderr, f"Missing Fix: hint for '{cmd}' on {engine}: {sub_res.stderr}"


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_worktree_telemetry_reports_prunable_worktree(
    tmp_path: Path, engine: str
) -> None:
    """Worktree telemetry: doctor --json reports stale_worktree_count >= 1 for prunable worktree."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    wt_dir = tmp_path / "wt_prunable"
    add_res = run_git(repo, ["worktree", "add", str(wt_dir), "-b", "wt-prunable"])
    assert add_res.returncode == 0, f"{add_res.stdout}\n{add_res.stderr}"
    shutil.rmtree(wt_dir)
    doc_res = run_rig_cli(rig_dir, ["doctor", "--json"], env_overrides=_engine_env(engine), cwd=repo)
    assert_no_traceback(doc_res)
    assert isinstance(doc_res.json_payload, dict), f"Expected JSON: {doc_res.stdout}"
    stale_count = doc_res.json_payload.get("stale_worktree_count", 0)
    assert stale_count >= 1, f"Expected stale_worktree_count >= 1, got {stale_count}: {doc_res.json_payload}"
