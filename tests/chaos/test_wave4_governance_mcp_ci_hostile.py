"""Layer A deterministic chaos tests for Wave 4 personas (H2, H4, H5, H6, A5, A6, A7)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from .harness import (
    assert_no_traceback,
    init_git_rig,
    init_solo_rig,
    run_rig_cli,
    send_mcp_rpc,
)


def _init_profile_rig(tmp_path: Path, profile: str) -> Path:
    repo = tmp_path / f"{profile}_repo"
    repo.mkdir(parents=True, exist_ok=True)
    rig_dir = repo / ".stigmerig"
    res = run_rig_cli(rig_dir, ["init", "--profile", profile, "--no-icm"], cwd=repo)
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
    return rig_dir


@pytest.mark.chaos
@pytest.mark.sqlite
def test_h2_impatient_cli_errors_and_fast_refocus(tmp_path: Path) -> None:
    """H2 (BSI-01, BSI-03): bad flags exit 2 without traceback; refocus --no-git --json exits 0."""
    rig_dir = init_solo_rig(tmp_path)
    bad = run_rig_cli(rig_dir, ["task", "list", "--bogus-flag"])
    assert bad.returncode == 2
    assert_no_traceback(bad)
    ref = run_rig_cli(rig_dir, ["refocus", "--no-git", "--json"])
    assert ref.returncode == 0
    assert isinstance(ref.json_payload, dict)
    assert_no_traceback(ref)


@pytest.mark.chaos
@pytest.mark.sqlite
def test_h4_rubber_stamper_blocked_by_team_policy_and_evidence(tmp_path: Path) -> None:
    """H4 (BSI-04, BSI-07): team profile blocks self-approval and empty evidence."""
    rig_dir = _init_profile_rig(tmp_path, "team")
    assert run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-H4-01", "--title", "Rubber stamp"]).returncode == 0
    assert run_rig_cli(rig_dir, ["task", "claim", "--id", "TSK-H4-01", "--agent", "builder/h4"]).returncode == 0
    self_res = run_rig_cli(
        rig_dir,
        ["task", "done", "--id", "TSK-H4-01", "--agent", "builder/h4", "--allow-self-approval"],
    )
    assert self_res.returncode != 0
    assert_no_traceback(self_res)
    empty_ev = tmp_path / "empty.txt"
    empty_ev.write_text("", encoding="utf-8")
    ev_res = run_rig_cli(
        rig_dir,
        ["task", "done", "--id", "TSK-H4-01", "--agent", "builder/h4", "--verifier", "verifier/v4", "--evidence", str(empty_ev)],
    )
    assert ev_res.returncode != 0
    assert_no_traceback(ev_res)


@pytest.mark.chaos
@pytest.mark.sqlite
def test_h5_enterprise_compliance_witness_and_policy_check(tmp_path: Path) -> None:
    """H5 (BSI-05, BSI-07, BSI-10): enterprise witness verifies and policy check exits cleanly."""
    rig_dir = _init_profile_rig(tmp_path, "enterprise")
    assert run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-H5-01", "--title", "Compliance"]).returncode == 0
    assert run_rig_cli(rig_dir, ["task", "claim", "--id", "TSK-H5-01", "--agent", "builder/h5"]).returncode == 0
    assert run_rig_cli(rig_dir, ["task", "review", "--id", "TSK-H5-01", "--agent", "builder/h5", "--summary", "OK"]).returncode == 0
    assert run_rig_cli(rig_dir, ["task", "approve", "--id", "TSK-H5-01", "--verifier", "verifier/auditor-v5"]).returncode == 0
    witness = tmp_path / "witness.json"
    wit_res = run_rig_cli(rig_dir, ["audit", "witness", "--output", str(witness)])
    assert wit_res.returncode == 0, f"{wit_res.stdout}\n{wit_res.stderr}"
    ver_res = run_rig_cli(rig_dir, ["audit", "verify", "--witness", str(witness), "--min-entries", "1", "--json"])
    assert ver_res.returncode == 0, f"{ver_res.stdout}\n{ver_res.stderr}"
    pol_res = run_rig_cli(rig_dir, ["policy", "check", "--json"])
    assert pol_res.returncode in (0, 1)
    assert_no_traceback(pol_res)


@pytest.mark.chaos
@pytest.mark.sqlite
def test_h6_skeptical_lead_policy_migrate_preview_zero_write(tmp_path: Path) -> None:
    """H6 (BSI-02, BSI-10): policy migrate --to team without --apply makes zero rig.json writes."""
    rig_dir = init_solo_rig(tmp_path)
    rig_json = rig_dir / "rig.json"
    before = rig_json.read_bytes()
    res = run_rig_cli(rig_dir, ["policy", "migrate", "--to", "team"])
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
    assert rig_json.read_bytes() == before
    assert_no_traceback(res)


@pytest.mark.chaos
@pytest.mark.sqlite
def test_a5_headless_mcp_protocol_versions_and_readonly_rbac(tmp_path: Path) -> None:
    """A5 (BSI-01, BSI-07): MCP supports 2024-11-05 and 2025-06-18, hides allow_personal, denies writes."""
    rig_dir = _init_profile_rig(tmp_path, "enterprise")
    for proto in ("2024-11-05", "2025-06-18"):
        resps = send_mcp_rpc(
            rig_dir,
            [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": proto, "capabilities": {}, "clientInfo": {"name": "a5", "version": "1.0"}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "stigmerig_task_create", "arguments": {"id": "TSK-A5", "title": "Deny"}}},
            ],
        )
        by_id = {r.get("id"): r for r in resps}
        assert 1 in by_id and 2 in by_id and 3 in by_id
        assert "allow_personal" not in json.dumps(by_id[2])
        call = by_id[3]
        assert "error" in call or bool(call.get("result", {}).get("isError"))


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.git_io
def test_a6_async_ci_record_writes_worm_receipt(tmp_path: Path) -> None:
    """A6 (BSI-05, BSI-10): fresh git repo + init records local CI receipt without .gitignore."""
    repo, rig_dir = init_git_rig(tmp_path, profile="team")
    res = run_rig_cli(rig_dir, ["gate", "--ci-record", "--provider", "local", "--agent", "ci/a6", "--json"], cwd=repo)
    assert res.returncode == 0, f"{res.stdout}\n{res.stderr}"
    verify = run_rig_cli(rig_dir, ["audit", "verify", "--json"], cwd=repo)
    assert verify.returncode == 0, f"{verify.stdout}\n{verify.stderr}"
    assert_no_traceback(verify)


@pytest.mark.chaos
@pytest.mark.sqlite
def test_a7_hostile_control_bytes_and_worm_trigger_immutability(tmp_path: Path) -> None:
    """A7 (BSI-04, BSI-07): control bytes rejected; direct SQL DELETE/UPDATE aborts on audit_log."""
    rig_dir = _init_profile_rig(tmp_path, "enterprise")
    bad = run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-A7-01", "--title", "Bad\x07title"])
    assert bad.returncode != 0
    assert_no_traceback(bad)
    assert run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-A7-OK", "--title", "Seed row"]).returncode == 0
    conn = sqlite3.connect(str(rig_dir / "audit.db"))
    try:
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("DELETE FROM audit_log")
        with pytest.raises(sqlite3.DatabaseError):
            conn.execute("UPDATE audit_log SET action = 'tampered'")
    finally:
        conn.close()
