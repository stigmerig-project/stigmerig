"""Unit tests for progressive rig.json profiles and 4-chunk Cowan doctor CLI."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import apply_rig_profile, build_profile_rig_patch  # noqa: E402
from stigmerig.doctor import format_doctor_text, run_rig_doctor  # noqa: E402


def test_build_profile_rig_patch_valid_and_invalid() -> None:
    """build_profile_rig_patch returns expected keys for solo/team/enterprise and rejects invalid."""
    solo = build_profile_rig_patch("solo")
    assert solo == {"enforce_code_health": True}

    team = build_profile_rig_patch("team")
    assert team == {
        "enforce_code_health": True,
        "max_pending_review": 3,
        "allowed_teams": ["default"],
        "allow_self_approval": False,
    }

    enterprise = build_profile_rig_patch(" ENTERPRISE ")
    assert enterprise == {
        "enforce_code_health": True,
        "max_pending_review": 3,
        "allowed_teams": ["default"],
        "allow_self_approval": False,
        "budgets": {"max_tokens": 500000, "warn_ratio": 0.8},
        "mcp": {"denied_tools": []},
        "plan_review": {"independence_mode": "cross_model"},
    }

    for bad in ("invalid", "", "org"):
        with pytest.raises(ValueError, match="Unknown profile"):
            build_profile_rig_patch(bad)


def test_apply_rig_profile_idempotent_nested_merge(tmp_path: Path) -> None:
    """apply_rig_profile idempotently merges defaults while preserving custom keys and nested dicts."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    rig_json = rig_dir / "rig.json"
    rig_json.write_text(
        json.dumps(
            {
                "custom_user_key": "keep-me",
                "allowed_teams": ["platform"],
                "budgets": {"max_tokens": 100000},
                "mcp": {"allowed_tools": ["read_file"]},
                "plan_review": {"reviewer": "gemini"},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    first = apply_rig_profile(rig_dir, "enterprise")
    assert first["custom_user_key"] == "keep-me"
    assert first["enforce_code_health"] is True
    assert first["max_pending_review"] == 3
    assert first["allowed_teams"] == ["platform"]
    assert first["budgets"] == {"max_tokens": 100000, "warn_ratio": 0.8}
    assert first["mcp"] == {"denied_tools": [], "allowed_tools": ["read_file"]}
    assert first["plan_review"] == {"independence_mode": "cross_model", "reviewer": "gemini"}

    snapshot_after_first = rig_json.read_text(encoding="utf-8")
    second = apply_rig_profile(rig_dir, "enterprise")
    assert second == first
    assert rig_json.read_text(encoding="utf-8") == snapshot_after_first


def test_cli_init_profile_enterprise_initializes_dbs_and_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI init --profile enterprise --path <dir> initializes DBs and writes enterprise policy."""
    rig_dir = tmp_path / "proj" / ".stigmerig"
    rc = cli.main(["init", "--profile", "enterprise", "--path", str(rig_dir)])
    assert rc == 0

    out = capsys.readouterr().out
    assert "profile=enterprise" in out
    assert (rig_dir / "queue.db").is_file()
    assert (rig_dir / "audit.db").is_file()

    cfg = json.loads((rig_dir / "rig.json").read_text(encoding="utf-8"))
    assert cfg["budgets"] == {"max_tokens": 500000, "warn_ratio": 0.8}
    assert cfg["allowed_teams"] == ["default"]
    assert cfg["mcp"]["denied_tools"] == []
    assert cfg["plan_review"]["independence_mode"] == "cross_model"


def test_doctor_uninitialized_dir_critical_exit_1_and_init_hint(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """run_rig_doctor and CLI doctor on an uninitialized dir return critical, rc=1, and init hint."""
    uninit_dir = tmp_path / "empty_rig"
    uninit_dir.mkdir(parents=True, exist_ok=True)

    report = run_rig_doctor(uninit_dir)
    assert report["status"] == "critical"
    assert report["verdict"]["status"] == "critical"
    assert "init" in report["verdict"]["next_action"]
    assert any(
        iss["code"] == "missing_queue_db" and "init" in iss["fix"]
        for iss in report["state_and_audit"]["issues"]
    )

    rc_text = cli.main(["--rig-dir", str(uninit_dir), "doctor"])
    assert rc_text == 1
    text_out = capsys.readouterr().out
    assert "init" in text_out
    assert "[VERDICT] status=critical" in text_out

    rc_json = cli.main(["--rig-dir", str(uninit_dir), "doctor", "--json"])
    assert rc_json == 1
    json_out = json.loads(capsys.readouterr().out)
    assert json_out["status"] == "critical"
    assert "init" in json_out["verdict"]["next_action"]


def test_doctor_enterprise_budget_halt_critical_and_no_secret_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Enterprise rig with tokens_in > max_tokens reports critical + budget_halt without leaking secrets."""
    rig_dir = tmp_path / "ent" / ".stigmerig"
    assert cli.main(["init", "--profile", "enterprise", "--path", str(rig_dir)]) == 0
    capsys.readouterr()

    secret_in_cfg = "sk-hermetic-raw-secret-cfg-987654"
    secret_in_env = "ghp_hermetic_raw_secret_env_123456"
    monkeypatch.setenv("STIGMERIG_TEST_RAW_SECRET", secret_in_env)

    cfg_path = rig_dir / "rig.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["api_key"] = secret_in_cfg
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

    db = StigmeRigDB(rig_dir=rig_dir)
    db.record_task_usage("TSK-BUDGET-1", "done", {"tokens_in": 600000, "tokens_out": 0})

    report = run_rig_doctor(rig_dir)
    assert report["status"] == "critical"
    assert report["policy_and_hygiene"]["budget_status"] == "halt"
    assert any(
        iss["code"] == "budget_halt" and iss["level"] == "FAIL"
        for iss in report["policy_and_hygiene"]["issues"]
    )

    rendered = format_doctor_text(report)
    serialized = json.dumps(report)
    for secret in (secret_in_cfg, secret_in_env):
        assert secret not in rendered
        assert secret not in serialized


def test_doctor_healthy_rig_cowan_lines_elapsed_and_exit_0(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """run_rig_doctor and format_doctor_text on a healthy rig return 4 clean Cowan lines and rc=0."""
    rig_dir = tmp_path / "healthy" / ".stigmerig"
    assert cli.main(["init", "--profile", "enterprise", "--path", str(rig_dir)]) == 0
    capsys.readouterr()

    _cfg_p = rig_dir / "rig.json"
    _cfg_d = json.loads(_cfg_p.read_text(encoding="utf-8"))
    _cfg_d.setdefault("mcp", {})["roles"] = {"readonly": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get", "stigmerig_doctor", "stigmerig_policy_check"]}
    _cfg_p.write_text(json.dumps(_cfg_d, indent=2), encoding="utf-8")
    (rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")

    report = run_rig_doctor(rig_dir)
    assert report["status"] == "healthy"
    assert report["elapsed_ms"] >= 0
    assert report["verdict"]["issue_count"] == 0

    lines = format_doctor_text(report).splitlines()
    assert len(lines) == 4
    assert "State & Audit" in lines[0]
    assert "Policy & Hygiene" in lines[1]
    assert "Queue & Leases" in lines[2]
    assert lines[3].startswith("[VERDICT]")

    rc = cli.main(["--rig-dir", str(rig_dir), "doctor"])
    assert rc == 0
    cli_lines = capsys.readouterr().out.strip().splitlines()
    assert len(cli_lines) == 4
    assert "State & Audit" in cli_lines[0]
    assert "Policy & Hygiene" in cli_lines[1]
    assert "Queue & Leases" in cli_lines[2]
    assert cli_lines[3].startswith("[VERDICT] status=healthy")
