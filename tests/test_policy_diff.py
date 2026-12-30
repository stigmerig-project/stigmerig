"""Hermetic unit tests for StigmeRig policy diff preview and progressive profile upgrades."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig import policy as policy_mod  # noqa: E402
from stigmerig.cli_dispatch import _fast_parse_policy, try_fast_stateless_argv  # noqa: E402
from stigmerig.db_helpers import merge_rig_profile_dict  # noqa: E402
from stigmerig.policy import diff_rig_profile, format_policy_diff_text  # noqa: E402


def _write_rig(rig_dir: Path, payload: Any) -> Path:
    rig_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = rig_dir / "rig.json"
    if isinstance(payload, str):
        cfg_path.write_text(payload, encoding="utf-8")
    else:
        cfg_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return cfg_path


def test_policy_diff_missing_rig_json_is_read_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Missing rig.json guesses 'none', previews additions, and does not write rig.json to disk."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = rig_dir / "rig.json"

    res = diff_rig_profile(rig_dir, "solo")
    assert res["ok"] is True
    assert res["exit_code"] == 0
    assert res["current_profile_guess"] == "none"
    assert res["target_profile"] == "solo"
    assert res["additions"] == {"enforce_code_health": True}
    assert res["changes"] == {}
    assert not cfg_path.exists()

    rc = cli.main(["--rig-dir", str(rig_dir), "policy", "diff", "--profile", "team", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["current_profile_guess"] == "none"
    assert payload["target_profile"] == "team"
    assert payload["additions"] == {
        "enforce_code_health": True,
        "max_pending_review": 3,
        "allowed_teams": ["default"],
        "allow_self_approval": False,
    }
    assert payload["changes"] == {}
    assert not cfg_path.exists()


def test_policy_diff_profile_progression_and_idempotency(tmp_path: Path) -> None:
    """Verify solo -> team -> enterprise progression and idempotent enterprise -> enterprise."""
    rig_dir = tmp_path / ".stigmerig"

    # Empty -> solo via merge_rig_profile_dict
    solo_cfg = merge_rig_profile_dict({}, "solo")
    assert solo_cfg == {"enforce_code_health": True}
    _write_rig(rig_dir, solo_cfg)

    # solo -> team
    solo_to_team = diff_rig_profile(rig_dir, "team")
    assert solo_to_team["ok"] is True
    assert solo_to_team["current_profile_guess"] == "solo"
    assert solo_to_team["target_profile"] == "team"
    assert solo_to_team["additions"] == {
        "max_pending_review": 3,
        "allowed_teams": ["default"],
        "allow_self_approval": False,
    }
    assert solo_to_team["changes"] == {}

    # team -> enterprise
    team_cfg = merge_rig_profile_dict(solo_cfg, "team")
    _write_rig(rig_dir, team_cfg)
    team_to_ent = diff_rig_profile(rig_dir, "enterprise")
    assert team_to_ent["ok"] is True
    assert team_to_ent["current_profile_guess"] == "team"
    assert team_to_ent["target_profile"] == "enterprise"
    assert team_to_ent["additions"] == {
        "budgets": {"max_tokens": 500000, "warn_ratio": 0.8},
        "mcp": {"denied_tools": []},
        "plan_review": {"independence_mode": "cross_model"},
    }
    assert team_to_ent["changes"] == {}

    # enterprise -> enterprise (idempotent)
    ent_cfg = merge_rig_profile_dict(team_cfg, "enterprise")
    _write_rig(rig_dir, ent_cfg)
    ent_to_ent = diff_rig_profile(rig_dir, "enterprise")
    assert ent_to_ent["ok"] is True
    assert ent_to_ent["current_profile_guess"] == "enterprise"
    assert ent_to_ent["target_profile"] == "enterprise"
    assert ent_to_ent["additions"] == {}
    assert ent_to_ent["changes"] == {}


def test_policy_diff_partial_nested_dicts_only_adds_missing_subkeys(tmp_path: Path) -> None:
    """Partial budgets, mcp, and plan_review dicts surface only missing subkeys in additions."""
    rig_dir = tmp_path / ".stigmerig"
    existing = {
        "enforce_code_health": True,
        "max_pending_review": 3,
        "allowed_teams": ["platform"],
        "budgets": {"max_tokens": 120000},
        "mcp": {"allowed_tools": ["read_file"]},
        "plan_review": {"independence_mode": "same_model"},
    }
    _write_rig(rig_dir, existing)

    merged = merge_rig_profile_dict(existing, "enterprise")
    assert merged["budgets"] == {"max_tokens": 120000, "warn_ratio": 0.8}
    assert merged["mcp"] == {"denied_tools": [], "allowed_tools": ["read_file"]}
    assert merged["plan_review"] == {"independence_mode": "same_model"}

    res = diff_rig_profile(rig_dir, "enterprise")
    assert res["ok"] is True
    assert res["additions"] == {
        "allow_self_approval": False,
        "budgets.warn_ratio": 0.8,
        "mcp.denied_tools": [],
    }
    assert "plan_review.independence_mode" not in res["additions"]
    assert res["changes"] == {}


def test_policy_diff_enforce_code_health_false_and_non_bool(tmp_path: Path) -> None:
    """enforce_code_health=False and non-bool values appear in changes with expected 'from'/'to'."""
    rig_dir = tmp_path / ".stigmerig"

    _write_rig(rig_dir, {"enforce_code_health": False})
    res_false = diff_rig_profile(rig_dir, "solo")
    assert res_false["ok"] is True
    assert res_false["additions"] == {}
    assert res_false["changes"] == {"enforce_code_health": {"from": False, "to": True}}
    assert merge_rig_profile_dict({"enforce_code_health": False}, "solo")["enforce_code_health"] is True

    _write_rig(rig_dir, {"enforce_code_health": "yes"})
    res_non_bool = diff_rig_profile(rig_dir, "solo")
    assert res_non_bool["ok"] is True
    assert res_non_bool["additions"] == {}
    assert res_non_bool["changes"] == {"enforce_code_health": {"from": "<non_bool>", "to": True}}
    assert merge_rig_profile_dict({"enforce_code_health": "yes"}, "solo")["enforce_code_health"] is True


def test_policy_diff_zero_secret_echo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """secrets.extra_patterns and high-entropy unknown keys never echo in JSON or text output."""
    rig_dir = tmp_path / ".stigmerig"
    extra_pat = r"CUSTOM_ENTROPY_SECRET_[A-Z0-9]{16}"
    extra_desc = "Proprietary token descriptor should never echo"
    secret_key = "SK_PROD_" + "HIGH_ENTROPY_8877665544332211"
    nested_secret_key = "GH_PAT_" + "99887766554433221100"
    secret_val = "ghp_" + "7" * 36

    _write_rig(
        rig_dir,
        {
            "secrets": {"extra_patterns": [{"pattern": extra_pat, "description": extra_desc}]},
            secret_key: secret_val,
            "mcp": {nested_secret_key: True},
        },
    )

    res = diff_rig_profile(rig_dir, "enterprise")
    assert res["ok"] is True
    warning_fields = [w["field"] for w in res["policy_warnings_after"]]
    assert "<redacted_key>" in warning_fields
    assert "mcp.<redacted_key>" in warning_fields

    rendered_text = format_policy_diff_text(res)
    serialized_json = json.dumps(res)

    rc_json = cli.main(["--rig-dir", str(rig_dir), "policy", "diff", "--profile", "enterprise", "--json"])
    assert rc_json == 0
    cli_json_out = capsys.readouterr().out

    rc_text = cli.main(["--rig-dir", str(rig_dir), "policy", "diff", "--profile", "enterprise"])
    assert rc_text == 0
    cli_text_out = capsys.readouterr().out

    for blob in (rendered_text, serialized_json, cli_json_out, cli_text_out):
        for forbidden in (extra_pat, extra_desc, secret_key, nested_secret_key, secret_val):
            assert forbidden not in blob


def test_policy_diff_symlink_blocked_exit_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Symlink/reparse link rig.json fails closed with ok=False and exit_code=2."""
    rig_dir = tmp_path / ".stigmerig"
    cfg_path = _write_rig(rig_dir, {"enforce_code_health": True})
    monkeypatch.setattr(policy_mod, "_is_reparse_link", lambda p: p == cfg_path)

    res = diff_rig_profile(rig_dir, "team")
    assert res["ok"] is False
    assert res["exit_code"] == 2
    assert res["error"] == "policy_symlink_blocked"

    rc = cli.main(["--rig-dir", str(rig_dir), "policy", "diff", "--profile", "team", "--json"])
    assert rc == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["exit_code"] == 2


@pytest.mark.parametrize(
    "raw_text",
    [
        "{malformed-json",
        "[]",
        '["a"]',
        '"scalar"',
        "123",
    ],
)
def test_policy_diff_malformed_or_non_dict_root_exit_2(
    tmp_path: Path, raw_text: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Malformed JSON or non-dict root returns ok=False and exit_code=2."""
    rig_dir = tmp_path / ".stigmerig"
    _write_rig(rig_dir, raw_text)

    res = diff_rig_profile(rig_dir, "solo")
    assert res["ok"] is False
    assert res["exit_code"] == 2
    assert res["error"] == "invalid_rig_json"

    rc = cli.main(["--rig-dir", str(rig_dir), "policy", "diff", "--profile=solo", "--json"])
    assert rc == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["exit_code"] == 2


def test_policy_diff_fast_path_cli_parity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Fast-path _fast_parse_policy and cli.main handle '--profile team --json' and '--profile=solo'."""
    rig_dir = tmp_path / ".stigmerig"
    _write_rig(rig_dir, {"enforce_code_health": True})

    ns_team = _fast_parse_policy(str(rig_dir), ["diff", "--profile", "team", "--json"])
    assert ns_team is not None
    assert ns_team.command == "policy"
    assert ns_team.subcommand == "diff"
    assert ns_team.profile == "team"
    assert ns_team.json is True

    ns_solo = try_fast_stateless_argv(["--rig-dir", str(rig_dir), "policy", "diff", "--profile=solo"])
    assert ns_solo is not None
    assert ns_solo.command == "policy"
    assert ns_solo.subcommand == "diff"
    assert ns_solo.profile == "solo"
    assert ns_solo.json is False

    rc_team = cli.main(["--rig-dir", str(rig_dir), "policy", "diff", "--profile", "team", "--json"])
    assert rc_team == 0
    team_payload = json.loads(capsys.readouterr().out)
    assert team_payload == diff_rig_profile(rig_dir, "team")

    rc_solo_eq = cli.main(["--rig-dir", str(rig_dir), "policy", "diff", "--profile=solo", "--json"])
    assert rc_solo_eq == 0
    solo_payload = json.loads(capsys.readouterr().out)
    assert solo_payload == diff_rig_profile(rig_dir, "solo")
    assert solo_payload["additions"] == {}
    assert solo_payload["changes"] == {}
