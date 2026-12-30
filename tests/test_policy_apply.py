"""Hermetic unit tests for StigmeRig policy apply, commit, rollback, and fast-path parsing."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig import policy as policy_mod  # noqa: E402
from stigmerig.cli_dispatch import _fast_parse_policy, try_fast_stateless_argv  # noqa: E402
from stigmerig.policy import (  # noqa: E402
    _commit_rig_policy,
    _load_existing_rig,
    apply_rig_profile_policy,
    diff_rig_profile,
    format_policy_apply_text,
    validate_rig_policy,
)


def _write_rig(rig_dir: Path, payload: Any) -> Path:
    rig_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = rig_dir / "rig.json"
    if isinstance(payload, str):
        cfg_path.write_text(payload, encoding="utf-8")
    else:
        cfg_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return cfg_path


@pytest.mark.parametrize("profile", ["solo", "team", "enterprise"])
def test_policy_apply_fresh_bootstrap_writes_formatted_json_and_idempotent(
    tmp_path: Path, profile: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Missing rig.json bootstraps cleanly for solo/team/enterprise with indent=2 and trailing newline."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = rig_dir / "rig.json"

    rc = cli.main(["--rig-dir", str(rig_dir), "policy", "apply", "--profile", profile, "--json"])
    assert rc == 0
    first = json.loads(capsys.readouterr().out)
    assert first["ok"] is True
    assert first["exit_code"] == 0
    assert first["applied"] is True
    assert first["rolled_back"] is False
    assert first["backup_written"] is False
    assert first["current_profile_guess"] == "none"
    assert first["target_profile"] == profile

    raw_text = cfg_path.read_text(encoding="utf-8")
    assert raw_text.endswith("\n")
    parsed = json.loads(raw_text)
    assert raw_text == json.dumps(parsed, indent=2) + "\n"
    assert validate_rig_policy(rig_dir)["ok"] is True

    # Re-applying is idempotent
    second = apply_rig_profile_policy(rig_dir, profile)
    assert second["ok"] is True
    assert second["exit_code"] == 0
    assert second["applied"] is True
    assert second["additions"] == {}
    assert second["changes"] == {}
    assert cfg_path.read_text(encoding="utf-8") == raw_text


def test_policy_apply_idempotent_preserves_nested_custom_subkeys(tmp_path: Path) -> None:
    """Applying and re-applying enterprise preserves existing custom subkeys in budgets, mcp, and plan_review."""
    rig_dir = tmp_path / ".stigmerig"
    custom = {
        "enforce_code_health": True,
        "max_pending_review": 5,
        "allowed_teams": ["platform", "default"],
        "budgets": {"max_tokens": 120000},
        "mcp": {"allowed_tools": ["stigmerig_guide"]},
        "plan_review": {"independence_mode": "zero_episode"},
    }
    cfg_path = _write_rig(rig_dir, custom)

    first = apply_rig_profile_policy(rig_dir, "enterprise")
    assert first["ok"] is True
    assert first["exit_code"] == 0
    assert first["applied"] is True
    assert first["additions"] == {"allow_self_approval": False, "budgets.warn_ratio": 0.8, "mcp.denied_tools": []}
    assert first["changes"] == {}

    expected_after = {
        "enforce_code_health": True,
        "max_pending_review": 5,
        "allowed_teams": ["platform", "default"],
        "allow_self_approval": False,
        "budgets": {"max_tokens": 120000, "warn_ratio": 0.8},
        "mcp": {"denied_tools": [], "allowed_tools": ["stigmerig_guide"]},
        "plan_review": {"independence_mode": "zero_episode"},
    }
    on_disk_first = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert on_disk_first == expected_after

    second = apply_rig_profile_policy(rig_dir, "enterprise")
    assert second["ok"] is True
    assert second["exit_code"] == 0
    assert second["applied"] is True
    assert second["additions"] == {}
    assert second["changes"] == {}
    assert json.loads(cfg_path.read_text(encoding="utf-8")) == expected_after


def test_policy_apply_dry_run_matches_diff_and_writes_zero_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """--dry-run --json matches policy diff --json and creates zero files (.json, .bak, .tmp)."""
    # Case 1: missing rig.json
    rig_missing = tmp_path / "missing_rig" / ".stigmerig"
    rig_missing.mkdir(parents=True, exist_ok=True)

    rc_diff = cli.main(["--rig-dir", str(rig_missing), "policy", "diff", "--profile", "enterprise", "--json"])
    assert rc_diff == 0
    diff_payload = json.loads(capsys.readouterr().out)

    rc_dry = cli.main(
        ["--rig-dir", str(rig_missing), "policy", "apply", "--profile", "enterprise", "--dry-run", "--json"]
    )
    assert rc_dry == 0
    dry_payload = json.loads(capsys.readouterr().out)

    assert dry_payload["ok"] is True
    assert dry_payload["exit_code"] == 0
    assert dry_payload["dry_run"] is True
    assert dry_payload["applied"] is False
    assert dry_payload["backup_written"] is False
    assert dry_payload["additions"] == diff_payload["additions"]
    assert dry_payload["changes"] == diff_payload["changes"]
    assert dry_payload["current_profile_guess"] == diff_payload["current_profile_guess"]
    assert dry_payload["policy_warnings_after"] == diff_payload["policy_warnings_after"]
    assert list(rig_missing.iterdir()) == []

    # Case 2: existing rig.json with change + additions
    rig_existing = tmp_path / "existing_rig" / ".stigmerig"
    cfg_path = _write_rig(rig_existing, {"enforce_code_health": False})
    before_bytes = cfg_path.read_bytes()

    diff_existing = diff_rig_profile(rig_existing, "team")
    dry_existing = apply_rig_profile_policy(rig_existing, "team", dry_run=True, backup=True)
    assert dry_existing["ok"] is True
    assert dry_existing["exit_code"] == 0
    assert dry_existing["dry_run"] is True
    assert dry_existing["applied"] is False
    assert dry_existing["backup_written"] is False
    assert dry_existing["additions"] == diff_existing["additions"]
    assert dry_existing["changes"] == diff_existing["changes"]
    assert cfg_path.read_bytes() == before_bytes
    assert [p.name for p in rig_existing.iterdir()] == ["rig.json"]


def test_policy_apply_symlinked_rig_json_and_rig_dir_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Symlinked rig.json or junctioned/symlinked rig_dir fails closed with exit_code=2 and zero writes."""
    rig_dir = tmp_path / ".stigmerig"
    cfg_path = _write_rig(rig_dir, {"enforce_code_health": True})
    before_bytes = cfg_path.read_bytes()

    # Symlinked rig_dir
    monkeypatch.setattr(policy_mod, "_is_reparse_link", lambda p: p == rig_dir)
    loaded, had_existing, pre_sha, err = _load_existing_rig(rig_dir)
    assert (loaded, had_existing, pre_sha, err) == (None, False, None, "policy_symlink_blocked")

    rc_dir = cli.main(["--rig-dir", str(rig_dir), "policy", "apply", "--profile", "team", "--json"])
    assert rc_dir == 2
    payload_dir = json.loads(capsys.readouterr().out)
    assert payload_dir["ok"] is False
    assert payload_dir["exit_code"] == 2
    assert payload_dir["applied"] is False
    assert payload_dir["error"] == "policy_symlink_blocked"
    assert cfg_path.read_bytes() == before_bytes
    assert [p.name for p in rig_dir.iterdir()] == ["rig.json"]

    # Symlinked rig.json
    monkeypatch.setattr(policy_mod, "_is_reparse_link", lambda p: p == cfg_path)
    res_file = apply_rig_profile_policy(rig_dir, "team", backup=True)
    assert res_file["ok"] is False
    assert res_file["exit_code"] == 2
    assert res_file["applied"] is False
    assert res_file["error"] == "policy_symlink_blocked"
    assert cfg_path.read_bytes() == before_bytes
    assert [p.name for p in rig_dir.iterdir()] == ["rig.json"]


@pytest.mark.parametrize("raw_text", ["{malformed-json", "[]", '["a"]', '"scalar"', "123"])
def test_policy_apply_malformed_or_non_dict_json_exit_2_zero_writes(
    tmp_path: Path, raw_text: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Malformed JSON or non-dict JSON returns exit_code=2 and writes zero files."""
    rig_dir = tmp_path / ".stigmerig"
    cfg_path = _write_rig(rig_dir, raw_text)

    rc = cli.main(["--rig-dir", str(rig_dir), "policy", "apply", "--profile", "solo", "--backup", "--json"])
    assert rc == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["exit_code"] == 2
    assert payload["applied"] is False
    assert payload["error"] == "invalid_rig_json"
    assert cfg_path.read_text(encoding="utf-8") == raw_text
    assert [p.name for p in rig_dir.iterdir()] == ["rig.json"]


@pytest.mark.parametrize(
    "bad_cfg",
    [
        {"unknown_key_here": True},
        {"budgets": {"max_tokens": -1}},
        {"allowed_teams": ["Invalid Team!"]},
    ],
)
def test_policy_apply_preflight_fail_exit_1_zero_writes(
    tmp_path: Path, bad_cfg: Dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    """Existing invalid key, budget, or team causing FAIL aborts with exit_code=1 and zero writes."""
    rig_dir = tmp_path / ".stigmerig"
    cfg_path = _write_rig(rig_dir, bad_cfg)
    before_bytes = cfg_path.read_bytes()

    rc = cli.main(["--rig-dir", str(rig_dir), "policy", "apply", "--profile", "solo", "--backup", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["exit_code"] == 1
    assert payload["applied"] is False
    assert payload["error"] == "preflight_policy_failed"
    assert any(i["level"] == "FAIL" for i in payload["policy_warnings_after"])
    assert cfg_path.read_bytes() == before_bytes
    assert [p.name for p in rig_dir.iterdir()] == ["rig.json"]


def test_policy_apply_zero_secret_echo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Unknown high-entropy key triggers <redacted_key> and never echoes in JSON or text output."""
    rig_dir = tmp_path / ".stigmerig"
    secret_key = "sk-live-fake-secret-99887766554433"
    cfg_path = _write_rig(rig_dir, {secret_key: "top-secret-value"})
    before_bytes = cfg_path.read_bytes()

    res = apply_rig_profile_policy(rig_dir, "enterprise")
    assert res["ok"] is False
    assert res["exit_code"] == 1
    assert res["applied"] is False
    fields = [w["field"] for w in res["policy_warnings_after"]]
    assert "<redacted_key>" in fields

    text_out = format_policy_apply_text(res)
    json_out = json.dumps(res)

    rc_json = cli.main(["--rig-dir", str(rig_dir), "policy", "apply", "--profile", "enterprise", "--json"])
    assert rc_json == 1
    cli_json = capsys.readouterr().out

    rc_text = cli.main(["--rig-dir", str(rig_dir), "policy", "apply", "--profile", "enterprise"])
    assert rc_text == 1
    cli_text = capsys.readouterr().out

    for blob in (text_out, json_out, cli_json, cli_text):
        assert secret_key not in blob
        assert "top-secret-value" not in blob
    assert cfg_path.read_bytes() == before_bytes


def test_policy_apply_backup_and_symlinked_bak_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--backup writes prior rig.json to rig.json.bak; symlinked rig.json.bak fails closed with exit_code=2."""
    rig_dir = tmp_path / ".stigmerig"
    prior = {"enforce_code_health": True}
    cfg_path = _write_rig(rig_dir, prior)
    bak_path = rig_dir / "rig.json.bak"

    res = apply_rig_profile_policy(rig_dir, "team", backup=True)
    assert res["ok"] is True
    assert res["exit_code"] == 0
    assert res["applied"] is True
    assert res["rolled_back"] is False
    assert res["backup_written"] is True
    assert bak_path.is_file()
    bak_raw = bak_path.read_text(encoding="utf-8")
    assert bak_raw.endswith("\n")
    assert json.loads(bak_raw) == prior
    assert json.loads(cfg_path.read_text(encoding="utf-8"))["allowed_teams"] == ["default"]

    # Now symlinked rig.json.bak blocks commit fail-closed
    before_bytes = cfg_path.read_bytes()
    monkeypatch.setattr(policy_mod, "_is_reparse_link", lambda p: p == bak_path)
    blocked = apply_rig_profile_policy(rig_dir, "enterprise", backup=True)
    assert blocked["ok"] is False
    assert blocked["exit_code"] == 2
    assert blocked["applied"] is False
    assert blocked["error"] == "policy_symlink_blocked"
    assert cfg_path.read_bytes() == before_bytes


def test_policy_apply_post_write_validation_failure_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Forced post-write validate_rig_policy failure restores prior rig.json or deletes on fresh bootstrap."""
    # Case 1: existing rig.json -> restored to prior content
    rig_existing = tmp_path / "existing" / ".stigmerig"
    prior = {"enforce_code_health": True}
    cfg_existing = _write_rig(rig_existing, prior)

    fake_fail = {
        "ok": False,
        "exit_code": 1,
        "status": "FAIL",
        "issues": [{"level": "FAIL", "code": "forced_post_fail", "field": "rig.json", "message": "boom"}],
    }
    monkeypatch.setattr(policy_mod, "validate_rig_policy", lambda _d: fake_fail)

    res_existing = apply_rig_profile_policy(rig_existing, "team", backup=True)
    assert res_existing["ok"] is False
    assert res_existing["exit_code"] == 1
    assert res_existing["applied"] is False
    assert res_existing["rolled_back"] is True
    assert res_existing["backup_written"] is True
    assert json.loads(cfg_existing.read_text(encoding="utf-8")) == prior
    assert "ROLLED_BACK" in format_policy_apply_text(res_existing)

    # Case 2: fresh bootstrap -> rig.json deleted on rollback
    rig_fresh = tmp_path / "fresh" / ".stigmerig"
    rig_fresh.mkdir(parents=True, exist_ok=True)
    cfg_fresh = rig_fresh / "rig.json"

    res_fresh = apply_rig_profile_policy(rig_fresh, "solo")
    assert res_fresh["ok"] is False
    assert res_fresh["exit_code"] == 1
    assert res_fresh["applied"] is False
    assert res_fresh["rolled_back"] is True
    assert res_fresh["backup_written"] is False
    assert not cfg_fresh.exists()


def test_policy_apply_concurrent_modification_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Modifying rig.json between _load_existing_rig and _commit_rig_policy aborts with concurrent_modification."""
    rig_dir = tmp_path / ".stigmerig"
    cfg_path = _write_rig(rig_dir, {"enforce_code_health": True})

    # Direct _commit_rig_policy check
    existing, had_existing, pre_sha, err = _load_existing_rig(rig_dir)
    assert err is None and existing is not None and had_existing is True and pre_sha is not None
    concurrent_payload = {"enforce_code_health": True, "max_pending_review": 9}
    _write_rig(rig_dir, concurrent_payload)
    concurrent_bytes = cfg_path.read_bytes()

    direct_res = _commit_rig_policy(
        rig_dir,
        existing,
        {"enforce_code_health": True, "allowed_teams": ["default"]},
        (had_existing, True, pre_sha),
    )
    assert direct_res["ok"] is False
    assert direct_res["exit_code"] == 2
    assert direct_res["applied"] is False
    assert direct_res["error"] == "concurrent_modification"
    assert cfg_path.read_bytes() == concurrent_bytes
    assert not (rig_dir / "rig.json.bak").exists()

    # End-to-end via apply_rig_profile_policy with monkeypatched _load_existing_rig
    orig_load = policy_mod._load_existing_rig

    def _mutate_after_load(p: Path):
        loaded = orig_load(p)
        _write_rig(p, {"enforce_code_health": True, "max_pending_review": 7})
        return loaded

    monkeypatch.setattr(policy_mod, "_load_existing_rig", _mutate_after_load)
    e2e_res = apply_rig_profile_policy(rig_dir, "team", backup=True)
    assert e2e_res["ok"] is False
    assert e2e_res["exit_code"] == 2
    assert e2e_res["applied"] is False
    assert e2e_res["error"] == "concurrent_modification"
    assert json.loads(cfg_path.read_text(encoding="utf-8")) == {"enforce_code_health": True, "max_pending_review": 7}
    assert not (rig_dir / "rig.json.bak").exists()


def test_policy_apply_fast_path_parser_parity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """try_fast_stateless_argv and _fast_parse_policy parse valid apply flags and reject invalid/--help."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)

    ns_flags = try_fast_stateless_argv(
        ["policy", "apply", "--profile", "team", "--dry-run", "--backup", "--json"]
    )
    assert ns_flags is not None
    assert ns_flags.command == "policy"
    assert ns_flags.subcommand == "apply"
    assert ns_flags.profile == "team"
    assert ns_flags.dry_run is True
    assert ns_flags.backup is True
    assert ns_flags.json is True
    assert ns_flags.rig_dir is None

    ns_eq = try_fast_stateless_argv(
        ["--rig-dir", str(rig_dir), "policy", "apply", "--profile=enterprise"]
    )
    assert ns_eq is not None
    assert ns_eq.command == "policy"
    assert ns_eq.subcommand == "apply"
    assert ns_eq.profile == "enterprise"
    assert ns_eq.dry_run is False
    assert ns_eq.backup is False
    assert ns_eq.json is False
    assert ns_eq.rig_dir == str(rig_dir)
    assert ns_eq == _fast_parse_policy(str(rig_dir), ["apply", "--profile=enterprise"])

    # Invalid profile / missing profile / --help / unknown flag return None
    assert try_fast_stateless_argv(["policy", "apply", "--profile", "invalid"]) is None
    assert try_fast_stateless_argv(["policy", "apply", "--profile=invalid"]) is None
    assert try_fast_stateless_argv(["policy", "apply"]) is None
    assert try_fast_stateless_argv(["policy", "apply", "--profile", "team", "--help"]) is None
    assert try_fast_stateless_argv(["policy", "apply", "--profile", "team", "-h"]) is None
    assert try_fast_stateless_argv(["policy", "apply", "--profile", "team", "--unknown"]) is None
    assert _fast_parse_policy(None, ["apply", "--profile", "invalid"]) is None
    assert _fast_parse_policy(None, ["apply", "--profile", "team", "--help"]) is None

    # CLI execution parity for --profile=enterprise --backup --json
    rc = cli.main(["--rig-dir", str(rig_dir), "policy", "apply", "--profile=enterprise", "--backup", "--json"])
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["ok"] is True
    assert cli_out["applied"] is True
    assert cli_out["target_profile"] == "enterprise"
