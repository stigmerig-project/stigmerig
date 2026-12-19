"""Hermetic unit tests for fail-closed stigmerig policy validation and doctor alignment."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig import policy as policy_mod  # noqa: E402
from stigmerig.doctor import run_rig_doctor  # noqa: E402
from stigmerig.policy import run_policy_command, validate_rig_policy  # noqa: E402


def _write_rig(rig_dir: Path, payload: Any) -> Path:
    rig_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = rig_dir / "rig.json"
    if isinstance(payload, str):
        cfg_path.write_text(payload, encoding="utf-8")
    else:
        cfg_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return cfg_path


def _issue_codes(result: Dict[str, Any]) -> list[str]:
    return [item["code"] for item in result["issues"]]


def test_policy_missing_rig_json_exit_2_and_cli_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Missing rig.json returns exit 2 and missing_rig_json via API and CLI --json."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)

    result = validate_rig_policy(rig_dir)
    assert result["ok"] is False
    assert result["exit_code"] == 2
    assert result["status"] == "FAIL"
    assert result["rig_json"] is False
    assert _issue_codes(result) == ["missing_rig_json"]

    rc = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--json"])
    assert rc == 2
    cli_payload = json.loads(capsys.readouterr().out)
    assert cli_payload["exit_code"] == 2
    assert [i["code"] for i in cli_payload["issues"]] == ["missing_rig_json"]

    rc_text = run_policy_command(SimpleNamespace(json=False), rig_dir)
    assert rc_text == 2
    assert "missing_rig_json" in capsys.readouterr().out


def test_policy_symlinked_rig_json_mocked_reparse_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Symlink/reparse link rig.json is blocked fail-closed with exit 2 and policy_symlink_blocked."""
    rig_dir = tmp_path / ".stigmerig"
    cfg_path = _write_rig(rig_dir, {"enforce_code_health": True})
    monkeypatch.setattr(policy_mod, "_is_reparse_link", lambda p: p == cfg_path)

    result = validate_rig_policy(rig_dir)
    assert result["ok"] is False
    assert result["exit_code"] == 2
    assert result["rig_json"] is False
    assert _issue_codes(result) == ["policy_symlink_blocked"]


def test_policy_symlinked_rig_json_os_symlink_if_supported(tmp_path: Path) -> None:
    """Real OS symlinked rig.json returns exit 2 and policy_symlink_blocked (skipped if OS denies)."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    target = tmp_path / "external_rig.json"
    target.write_text('{"enforce_code_health": true}\n', encoding="utf-8")
    link_path = rig_dir / "rig.json"
    try:
        link_path.symlink_to(target)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"OS denied symlink creation: {exc}")

    result = validate_rig_policy(rig_dir)
    assert result["ok"] is False
    assert result["exit_code"] == 2
    assert _issue_codes(result) == ["policy_symlink_blocked"]


@pytest.mark.parametrize(
    "raw_text",
    [
        "{not valid json",
        "[]",
        '["a", "b"]',
        '"just-a-string"',
        "42",
    ],
)
def test_policy_malformed_or_non_object_root_exit_2(tmp_path: Path, raw_text: str) -> None:
    """Malformed JSON or non-object root returns exit 2 and invalid_rig_json."""
    rig_dir = tmp_path / ".stigmerig"
    _write_rig(rig_dir, raw_text)

    result = validate_rig_policy(rig_dir)
    assert result["ok"] is False
    assert result["exit_code"] == 2
    assert result["rig_json"] is False
    assert _issue_codes(result) == ["invalid_rig_json"]


def test_policy_unknown_top_and_nested_keys_exit_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Unknown top-level and nested keys (budgets.extra, mcp.foo) return exit 1 and unknown_policy_key."""
    rig_dir = tmp_path / ".stigmerig"
    _write_rig(
        rig_dir,
        {
            "extra_top": True,
            "budgets": {"max_tokens": 1000, "extra": 5},
            "mcp": {"denied_tools": [], "foo": "bar"},
        },
    )

    rc = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["status"] == "FAIL"
    fields = {item["field"]: item["code"] for item in payload["issues"]}
    assert fields == {
        "extra_top": "unknown_policy_key",
        "budgets.extra": "unknown_policy_key",
        "mcp.foo": "unknown_policy_key",
    }


def test_policy_secret_like_unknown_key_redacted_never_echoed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Secret-like unknown key names are redacted to <redacted_key> and absent from JSON output."""
    rig_dir = tmp_path / ".stigmerig"
    secret_key = "SK_FAKE_" + "HIGH_ENTROPY_998877665544332211"
    nested_secret_key = "GH_TOKEN_" + "11223344556677889900"
    secret_val = "ghp_" + "9" * 36
    _write_rig(
        rig_dir,
        {
            secret_key: secret_val,
            "mcp": {nested_secret_key: True},
        },
    )

    rc = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--json"])
    assert rc == 1
    raw_out = capsys.readouterr().out
    payload = json.loads(raw_out)

    fields = [item["field"] for item in payload["issues"]]
    assert "<redacted_key>" in fields
    assert "mcp.<redacted_key>" in fields
    for forbidden in (secret_key, nested_secret_key, secret_val):
        assert forbidden not in raw_out


@pytest.mark.parametrize(
    "raw_budgets_json",
    [
        '{"budgets": {"max_usd": NaN}}',
        '{"budgets": {"max_usd": Infinity}}',
        '{"budgets": {"warn_ratio": NaN}}',
        '{"budgets": {"max_tokens": -1}}',
        '{"budgets": {"max_usd": -1.5}}',
        '{"budgets": {"max_tokens": true}}',
        '{"budgets": {"max_usd": true}}',
        '{"budgets": {"warn_ratio": true}}',
        '{"budgets": {"max_tokens": 1000, "warn_ratio": 0.0}}',
        '{"budgets": {"max_tokens": 1000, "warn_ratio": 1.0}}',
        '{"budgets": "not-an-object"}',
    ],
)
def test_policy_invalid_budgets_exit_1(tmp_path: Path, raw_budgets_json: str) -> None:
    """Invalid budgets (NaN, Inf, -1, bool, warn_ratio 0.0/1.0, non-dict) fail with exit 1."""
    rig_dir = tmp_path / ".stigmerig"
    _write_rig(rig_dir, raw_budgets_json)

    result = validate_rig_policy(rig_dir)
    assert result["ok"] is False
    assert result["exit_code"] == 1
    assert "invalid_budgets" in _issue_codes(result)


def test_policy_empty_budgets_warns_exit_0_and_valid_passes(tmp_path: Path) -> None:
    """Empty budgets {} emits WARN (exit 0), while valid budgets pass cleanly."""
    rig_warn = tmp_path / "warn_rig"
    _write_rig(rig_warn, {"budgets": {}})
    warn_res = validate_rig_policy(rig_warn)
    assert warn_res["ok"] is True
    assert warn_res["exit_code"] == 0
    assert warn_res["status"] == "WARN"
    assert warn_res["issues"][0]["level"] == "WARN"
    assert warn_res["issues"][0]["code"] == "empty_budgets"

    rig_ok = tmp_path / "ok_rig"
    _write_rig(rig_ok, {"budgets": {"max_tokens": 50000, "max_usd": 10.0, "warn_ratio": 0.8}})
    ok_res = validate_rig_policy(rig_ok)
    assert ok_res["ok"] is True
    assert ok_res["exit_code"] == 0
    assert ok_res["status"] == "PASS"
    assert ok_res["issues"] == []


@pytest.mark.parametrize(
    "teams_val",
    [
        [],
        "default",
        ["INVALID_SLUG!"],
        [123],
    ],
)
def test_policy_allowed_teams_invalid_exit_1(tmp_path: Path, teams_val: Any) -> None:
    """Empty list, non-list, or invalid team slug returns exit 1 and invalid_allowed_teams."""
    rig_dir = tmp_path / ".stigmerig"
    _write_rig(rig_dir, {"allowed_teams": teams_val})

    result = validate_rig_policy(rig_dir)
    assert result["ok"] is False
    assert result["exit_code"] == 1
    assert "invalid_allowed_teams" in _issue_codes(result)


def test_policy_allowed_teams_duplicate_and_missing_default_warn_exit_0(tmp_path: Path) -> None:
    """Duplicate team slug or omitted 'default' emits WARN and exits 0."""
    rig_dup = tmp_path / "dup"
    _write_rig(rig_dup, {"allowed_teams": ["default", "default"]})
    dup_res = validate_rig_policy(rig_dup)
    assert dup_res["ok"] is True
    assert dup_res["exit_code"] == 0
    assert dup_res["status"] == "WARN"
    assert _issue_codes(dup_res) == ["duplicate_team"]

    rig_nodef = tmp_path / "nodef"
    _write_rig(rig_nodef, {"allowed_teams": ["platform"]})
    nodef_res = validate_rig_policy(rig_nodef)
    assert nodef_res["ok"] is True
    assert nodef_res["exit_code"] == 0
    assert nodef_res["status"] == "WARN"
    assert _issue_codes(nodef_res) == ["missing_default_team"]


@pytest.mark.parametrize(
    "mcp_cfg",
    [
        {"allowed_tools": ["nonexistent_mcp_tool"]},
        {"denied_tools": ["nonexistent_mcp_tool"]},
        {"roles": {"worker": ["nonexistent_mcp_tool"]}},
    ],
)
def test_policy_mcp_unknown_tool_exit_1(tmp_path: Path, mcp_cfg: Dict[str, Any]) -> None:
    """Unknown tool name in allowed_tools, denied_tools, or roles fails with exit 1."""
    rig_dir = tmp_path / ".stigmerig"
    _write_rig(rig_dir, {"mcp": mcp_cfg})

    result = validate_rig_policy(rig_dir)
    assert result["ok"] is False
    assert result["exit_code"] == 1
    assert "unknown_mcp_tool" in _issue_codes(result)


def test_policy_mcp_overlaps_and_role_allowlist_warnings_exit_0(tmp_path: Path) -> None:
    """Overlap between allowed/denied and role tools denied/outside allowlist emit WARN (exit 0)."""
    rig_dir = tmp_path / ".stigmerig"
    _write_rig(
        rig_dir,
        {
            "mcp": {
                "allowed_tools": ["stigmerig_guide", "stigmerig_task_list"],
                "denied_tools": ["stigmerig_task_list"],
                "roles": {
                    "reviewer": ["stigmerig_task_list", "stigmerig_task_get"],
                },
            }
        },
    )

    result = validate_rig_policy(rig_dir)
    assert result["ok"] is True
    assert result["exit_code"] == 0
    assert result["status"] == "WARN"
    codes = set(_issue_codes(result))
    assert codes == {
        "mcp_allow_deny_overlap",
        "mcp_role_denied_overlap",
        "mcp_role_outside_allowlist",
    }
    assert all(item["level"] == "WARN" for item in result["issues"])


def test_policy_model_family_coherence_matrix(tmp_path: Path) -> None:
    """Validate require_distinct_model_family type checks, collisions, distinct families, and cross_model WARN."""
    rig_nonbool = tmp_path / "nonbool"
    _write_rig(rig_nonbool, {"require_distinct_model_family": "true"})
    res_nb = validate_rig_policy(rig_nonbool)
    assert res_nb["exit_code"] == 1
    assert _issue_codes(res_nb) == ["invalid_model_family_flag"]

    rig_collision = tmp_path / "collision"
    _write_rig(
        rig_collision,
        {
            "require_distinct_model_family": True,
            "archetype_models": {
                "diff_synthesizer": "claude-sonnet-4",
                "unit_tester": "claude-opus-4",
            },
        },
    )
    res_col = validate_rig_policy(rig_collision)
    assert res_col["exit_code"] == 1
    assert "model_family_collision" in _issue_codes(res_col)

    rig_distinct = tmp_path / "distinct"
    _write_rig(
        rig_distinct,
        {
            "require_distinct_model_family": True,
            "plan_review": {"independence_mode": "cross_model"},
            "archetype_models": {
                "diff_synthesizer": "claude-sonnet-4",
                "unit_tester": "gemini-2.5-flash",
            },
        },
    )
    res_ok = validate_rig_policy(rig_distinct)
    assert res_ok["exit_code"] == 0
    assert res_ok["status"] == "PASS"
    assert res_ok["issues"] == []

    rig_warn = tmp_path / "warn"
    _write_rig(
        rig_warn,
        {
            "require_distinct_model_family": False,
            "plan_review": {"independence_mode": "cross_model"},
        },
    )
    res_warn = validate_rig_policy(rig_warn)
    assert res_warn["exit_code"] == 0
    assert res_warn["status"] == "WARN"
    assert _issue_codes(res_warn) == ["cross_model_flag_disabled"]


def test_policy_zero_secret_echo_on_extra_patterns(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Literal secret regex in secrets.extra_patterns is never echoed in valid or invalid policy reports."""
    literal_secret_pat = "sk_live_" + "FAKE_PATTERN_9876543210ABCDEF"
    bad_regex_secret_pat = "sk_live_" + "BAD_REGEX_9876543210(["

    rig_valid = tmp_path / "valid_pat"
    _write_rig(
        rig_valid,
        {"secrets": {"extra_patterns": [{"pattern": literal_secret_pat, "description": "Custom secret"}]}},
    )
    res_valid = validate_rig_policy(rig_valid)
    assert res_valid["exit_code"] == 0
    assert literal_secret_pat not in json.dumps(res_valid)

    rig_invalid = tmp_path / "invalid_pat"
    _write_rig(
        rig_invalid,
        {"secrets": {"extra_patterns": [{"pattern": bad_regex_secret_pat, "description": "Broken regex"}]}},
    )
    rc = cli.main(["--rig-dir", str(rig_invalid), "policy", "check", "--json"])
    assert rc == 1
    out_raw = capsys.readouterr().out
    payload = json.loads(out_raw)
    assert "invalid_core_policy" in _issue_codes(payload)
    assert bad_regex_secret_pat not in out_raw
    assert literal_secret_pat not in out_raw


def test_doctor_alignment_reflects_policy_issues_and_corrupt_queue_db(tmp_path: Path) -> None:
    """run_rig_doctor mirrors policy check issues and handles corrupt queue.db budget lookup safely."""
    rig_dir = tmp_path / "proj" / ".stigmerig"
    assert cli.main(["init", "--profile", "solo", "--path", str(rig_dir)]) == 0
    (rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")

    # 1. Policy issue reflection (unknown key + cross_model warning)
    _write_rig(
        rig_dir,
        {
            "enforce_code_health": True,
            "unknown_drift_key": 1,
            "plan_review": {"independence_mode": "cross_model"},
        },
    )
    pol_res = validate_rig_policy(rig_dir)
    doc_rep = run_rig_doctor(rig_dir)
    assert doc_rep["status"] == "critical"
    doc_codes = {iss["code"] for iss in doc_rep["policy_and_hygiene"]["issues"]}
    for item in pol_res["issues"]:
        assert item["code"] in doc_codes

    # 2. Corrupt queue.db with valid budgets configured must not crash doctor
    _write_rig(
        rig_dir,
        {
            "enforce_code_health": True,
            "budgets": {"max_tokens": 10000, "warn_ratio": 0.8},
        },
    )
    (rig_dir / "queue.db").write_bytes(b"not-a-valid-sqlite-database-file")
    corrupt_rep = run_rig_doctor(rig_dir)
    assert corrupt_rep["status"] == "critical"
    assert corrupt_rep["policy_and_hygiene"]["budget_status"] == "error"
    assert any(
        iss["code"] == "budget_db_error" and iss["level"] == "FAIL"
        for iss in corrupt_rep["policy_and_hygiene"]["issues"]
    )
