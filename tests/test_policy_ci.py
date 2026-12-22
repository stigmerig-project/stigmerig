"""Red-first tests for opt-in rig.json ci policy validation (A1.1)."""

from __future__ import annotations

import json
from pathlib import Path

from stigmerig.policy import ci_policy, reject_local_receipt, validate_rig_policy


def _write_rig(tmp_path: Path, data: dict) -> Path:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "rig.json").write_text(json.dumps(data), encoding="utf-8")
    return rig_dir


def test_solo_rig_without_ci_validates(tmp_path: Path) -> None:
    rig_dir = _write_rig(tmp_path, {"enforce_code_health": True})
    res = validate_rig_policy(rig_dir)
    assert res["ok"] is True
    assert res["exit_code"] == 0
    defaults = ci_policy({})
    assert defaults["provider"] == "local"
    assert defaults["require_remote"] is False
    assert defaults["require_clean_tree"] is True
    assert defaults["digest_max_bytes"] == 2048
    assert reject_local_receipt({}, "local") is False


def test_valid_github_ci_block_and_reject_local(tmp_path: Path) -> None:
    cfg = {
        "enforce_code_health": True,
        "ci": {
            "provider": "github",
            "repo": "acme/stigmerig",
            "require_remote": True,
            "required_workflows": ["test.yml"],
            "require_clean_tree": True,
            "digest_max_bytes": 1024,
        },
    }
    rig_dir = _write_rig(tmp_path, cfg)
    res = validate_rig_policy(rig_dir)
    assert res["ok"] is True
    assert reject_local_receipt(cfg, "local") is True
    assert reject_local_receipt(cfg, "github") is False


def test_enterprise_profile_without_require_remote_fails_exit_2(tmp_path: Path) -> None:
    cfg = {
        "enforce_code_health": True,
        "allowed_teams": ["core"],
        "max_pending_review": 5,
        "budgets": {"max_tokens": 100000},
        "mcp": {"denied_tools": ["rm"]},
        "plan_review": {"independence_mode": "cross_model"},
        "ci": {"provider": "local", "require_remote": False},
    }
    rig_dir = _write_rig(tmp_path, cfg)
    res = validate_rig_policy(rig_dir)
    assert res["ok"] is False
    assert res["exit_code"] == 2
    assert any("ci" in i["field"] for i in res["issues"])


def test_enterprise_profile_missing_ci_opt_in_rejects_local_receipt(tmp_path: Path) -> None:
    cfg = {
        "enforce_code_health": True,
        "allowed_teams": ["default", "core"],
        "max_pending_review": 5,
        "budgets": {"max_tokens": 100000},
        "mcp": {"denied_tools": []},
        "plan_review": {"independence_mode": "cross_model"},
    }
    rig_dir = _write_rig(tmp_path, cfg)
    res = validate_rig_policy(rig_dir)
    assert res["ok"] is True
    assert reject_local_receipt(cfg, "local") is True
    assert reject_local_receipt(cfg, "github") is False


def test_invalid_ci_field_bounds_fail_exit_2(tmp_path: Path) -> None:
    bad_cases = [
        {"provider": "gitlab"},
        {"repo": "bad repo!!"},
        {"require_remote": "yes"},
        {"required_workflows": []},
        {"required_workflows": [f"w{i}.yml" for i in range(6)]},
        {"required_workflows": ["run.sh"]},
        {"require_clean_tree": 1},
        {"digest_max_bytes": 128},
        {"digest_max_bytes": 4096},
        {"digest_max_bytes": True},
    ]
    for ci_block in bad_cases:
        sub = tmp_path / str(abs(hash(json.dumps(ci_block, sort_keys=True))))
        rig_dir = _write_rig(sub, {"enforce_code_health": True, "ci": ci_block})
        res = validate_rig_policy(rig_dir)
        assert res["ok"] is False, f"expected fail for {ci_block}"
        assert res["exit_code"] == 2, f"expected exit 2 for {ci_block}, got {res['exit_code']}"
