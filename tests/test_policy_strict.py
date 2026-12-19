"""Hermetic unit tests for Cycle 19 Track A: `stigmerig policy check --strict [--json]`."""

from __future__ import annotations

import hashlib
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
from stigmerig.cli_dispatch import (  # noqa: E402
    _fast_parse_policy,
    build_single_stateless_parser,
    try_fast_stateless_argv,
)
from stigmerig.db_helpers import estimate_text_tokens  # noqa: E402
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402
from stigmerig.policy import run_policy_command, validate_rig_policy  # noqa: E402

EXPECTED_BASE_KEYS = frozenset({"ok", "exit_code", "status", "rig_json", "issues", "summary", "escalation_posture"})


def _write_rig(rig_dir: Path, payload: Any) -> Path:
    rig_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = rig_dir / "rig.json"
    if isinstance(payload, str):
        cfg_path.write_text(payload, encoding="utf-8")
    else:
        cfg_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return cfg_path


def _snapshot_tree(root: Path) -> Dict[Path, tuple[int, str]]:
    return {
        p.relative_to(root): (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


@pytest.mark.parametrize(
    "case",
    [
        ("pass", {"enforce_code_health": True, "budgets": {"max_tokens": 50000, "warn_ratio": 0.8}}, True, 0, "PASS", True),
        ("warn", {"budgets": {}}, True, 0, "WARN", True),
        ("fail", {"unknown_policy_field": True}, False, 1, "FAIL", True),
        ("missing", None, False, 2, "FAIL", False),
        ("malformed", "{not-valid-json", False, 2, "FAIL", False),
        ("non_dict", '["not", "a", "dict"]', False, 2, "FAIL", False),
    ],
)
def test_default_omission_parity_without_strict(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    case: tuple[str, Any, bool, int, str, bool],
) -> None:
    """Default strict=False and CLI without --strict omit 'strict' key and return exit 0 on WARN."""
    case_name, payload, expected_ok, expected_exit, expected_status, expected_rig_json = case
    rig_dir = tmp_path / case_name / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    if payload is not None:
        _write_rig(rig_dir, payload)

    api_default = validate_rig_policy(rig_dir)
    api_explicit_false = validate_rig_policy(rig_dir, strict=False)
    for res in (api_default, api_explicit_false):
        assert set(res.keys()) == EXPECTED_BASE_KEYS
        assert "strict" not in res
        assert res["ok"] is expected_ok
        assert res["exit_code"] == expected_exit
        assert res["status"] == expected_status
        assert res["rig_json"] is expected_rig_json

    rc_json = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--json"])
    assert rc_json == expected_exit
    out_json = json.loads(capsys.readouterr().out)
    assert set(out_json.keys()) == EXPECTED_BASE_KEYS
    assert "strict" not in out_json
    assert out_json == api_default

    rc_text = cli.main(["--rig-dir", str(rig_dir), "policy", "check"])
    assert rc_text == expected_exit
    out_text = capsys.readouterr().out
    assert f"Policy Check: {expected_status} (exit={expected_exit}," in out_text


@pytest.mark.parametrize(
    ("case_name", "payload", "expected_code"),
    [
        ("empty_budgets", {"budgets": {}}, "empty_budgets"),
        ("duplicate_team", {"allowed_teams": ["default", "default"]}, "duplicate_team"),
        ("missing_default_team", {"allowed_teams": ["platform"]}, "missing_default_team"),
        ("code_health_disabled", {"enforce_code_health": False}, "code_health_disabled"),
    ],
)
def test_strict_promotes_warn_to_exit_1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    case_name: str,
    payload: Dict[str, Any],
    expected_code: str,
) -> None:
    """--strict promotes WARN-only rigs to exit_code=1, ok=False, status='WARN', strict=True."""
    rig_dir = tmp_path / case_name / ".stigmerig"
    _write_rig(rig_dir, payload)

    api_res = validate_rig_policy(rig_dir, strict=True)
    assert api_res["ok"] is False
    assert api_res["exit_code"] == 1
    assert api_res["status"] == "WARN"
    assert api_res["strict"] is True
    assert api_res["summary"]["fail_count"] == 0
    assert api_res["summary"]["warn_count"] >= 1
    assert expected_code in [iss["code"] for iss in api_res["issues"]]

    rc_json = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict", "--json"])
    assert rc_json == 1
    cli_json = json.loads(capsys.readouterr().out)
    assert cli_json["ok"] is False
    assert cli_json["exit_code"] == 1
    assert cli_json["status"] == "WARN"
    assert cli_json["strict"] is True
    assert cli_json["summary"]["fail_count"] == 0
    assert cli_json["summary"]["warn_count"] >= 1
    assert cli_json == api_res

    rc_text = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict"])
    assert rc_text == 1
    out_text = capsys.readouterr().out
    assert "Policy Check: WARN (exit=1," in out_text


def test_strict_on_pass_returns_exit_0(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """--strict on a clean PASS rig returns exit_code=0, ok=True, status='PASS', strict=True."""
    rig_dir = tmp_path / "pass_strict" / ".stigmerig"
    _write_rig(
        rig_dir,
        {
            "enforce_code_health": True,
            "allowed_teams": ["default", "platform"],
            "budgets": {"max_tokens": 50000, "max_usd": 10.0, "warn_ratio": 0.8},
        },
    )

    api_res = validate_rig_policy(rig_dir, strict=True)
    assert api_res["ok"] is True
    assert api_res["exit_code"] == 0
    assert api_res["status"] == "PASS"
    assert api_res["strict"] is True
    assert api_res["issues"] == []

    rc_json = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict", "--json"])
    assert rc_json == 0
    cli_json = json.loads(capsys.readouterr().out)
    assert cli_json == api_res

    rc_text = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict"])
    assert rc_text == 0
    assert "Policy Check: PASS (exit=0," in capsys.readouterr().out


@pytest.mark.parametrize(
    ("case_name", "payload", "min_warns"),
    [
        ("fail_only", {"unknown_strict_key": 123}, 0),
        ("mixed_fail_and_warn", {"enforce_code_health": False, "budgets": {"max_tokens": -5}}, 1),
    ],
)
def test_strict_on_fail_and_mixed_fail_warn_returns_exit_1(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    case_name: str,
    payload: Dict[str, Any],
    min_warns: int,
) -> None:
    """--strict on FAIL and mixed FAIL+WARN returns exit_code=1, ok=False, status='FAIL', strict=True."""
    rig_dir = tmp_path / case_name / ".stigmerig"
    _write_rig(rig_dir, payload)

    api_res = validate_rig_policy(rig_dir, strict=True)
    assert api_res["ok"] is False
    assert api_res["exit_code"] == 1
    assert api_res["status"] == "FAIL"
    assert api_res["strict"] is True
    assert api_res["summary"]["fail_count"] >= 1
    assert api_res["summary"]["warn_count"] >= min_warns

    rc_json = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict", "--json"])
    assert rc_json == 1
    cli_json = json.loads(capsys.readouterr().out)
    assert cli_json == api_res

    rc_text = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict"])
    assert rc_text == 1
    assert "Policy Check: FAIL (exit=1," in capsys.readouterr().out


@pytest.mark.parametrize(
    ("case_name", "raw_text", "expected_code"),
    [
        ("missing", None, "missing_rig_json"),
        ("malformed", "{bad-json", "invalid_rig_json"),
        ("non_dict_list", '["a", "b"]', "invalid_rig_json"),
        ("non_dict_scalar", "42", "invalid_rig_json"),
    ],
)
def test_strict_preserves_exit_2_on_missing_malformed_nondict(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    case_name: str,
    raw_text: str | None,
    expected_code: str,
) -> None:
    """--strict preserves exit_code=2, ok=False, rig_json=False, status='FAIL', strict=True."""
    rig_dir = tmp_path / case_name / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    if raw_text is not None:
        _write_rig(rig_dir, raw_text)

    api_res = validate_rig_policy(rig_dir, strict=True)
    assert api_res["ok"] is False
    assert api_res["exit_code"] == 2
    assert api_res["rig_json"] is False
    assert api_res["status"] == "FAIL"
    assert api_res["strict"] is True
    assert [i["code"] for i in api_res["issues"]] == [expected_code]

    rc_json = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict", "--json"])
    assert rc_json == 2
    cli_json = json.loads(capsys.readouterr().out)
    assert cli_json == api_res

    rc_text = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict"])
    assert rc_text == 2
    assert "Policy Check: FAIL (exit=2," in capsys.readouterr().out


def test_strict_preserves_exit_2_on_symlinked_rig_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """--strict preserves exit_code=2 on OS symlinked rig.json (skips if OS denies symlinks)."""
    rig_dir = tmp_path / "symlink_strict" / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    target = tmp_path / "external_rig.json"
    target.write_text('{"budgets": {}}\n', encoding="utf-8")
    link_path = rig_dir / "rig.json"
    try:
        link_path.symlink_to(target)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"OS denied symlink creation: {exc}")

    api_res = validate_rig_policy(rig_dir, strict=True)
    assert api_res["ok"] is False
    assert api_res["exit_code"] == 2
    assert api_res["rig_json"] is False
    assert api_res["status"] == "FAIL"
    assert api_res["strict"] is True
    assert [i["code"] for i in api_res["issues"]] == ["policy_symlink_blocked"]

    rc_json = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict", "--json"])
    assert rc_json == 2
    assert json.loads(capsys.readouterr().out) == api_res


def test_strict_preserves_exit_2_on_mocked_reparse_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """--strict preserves exit_code=2 when _is_reparse_link flags rig.json."""
    rig_dir = tmp_path / "reparse_strict" / ".stigmerig"
    cfg_path = _write_rig(rig_dir, {"budgets": {}})
    monkeypatch.setattr(policy_mod, "_is_reparse_link", lambda p: p == cfg_path)

    api_res = validate_rig_policy(rig_dir, strict=True)
    assert api_res["ok"] is False
    assert api_res["exit_code"] == 2
    assert api_res["rig_json"] is False
    assert api_res["status"] == "FAIL"
    assert api_res["strict"] is True
    assert [i["code"] for i in api_res["issues"]] == ["policy_symlink_blocked"]

    rc_json = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict", "--json"])
    assert rc_json == 2
    assert json.loads(capsys.readouterr().out) == api_res


def test_strict_zero_secret_echo_and_zero_writes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """--strict never echoes secret-like unknown keys/values and writes zero files to disk."""
    rig_dir = tmp_path / "secret_strict" / ".stigmerig"
    secret_key = "SK_LIVE_" + "STRICT_SECRET_998877665544"
    nested_key = "GH_PAT_" + "STRICT_112233445566"
    secret_val = "ghp_" + "8" * 36
    _write_rig(
        rig_dir,
        {
            "budgets": {},
            secret_key: secret_val,
            "mcp": {nested_key: True},
        },
    )
    before = _snapshot_tree(tmp_path)

    api_res = validate_rig_policy(rig_dir, strict=True)
    assert api_res["exit_code"] == 1
    assert api_res["strict"] is True
    api_dump = json.dumps(api_res)
    for forbidden in (secret_key, nested_key, secret_val):
        assert forbidden not in api_dump

    rc_json = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict", "--json"])
    assert rc_json == 1
    cap_json = capsys.readouterr()
    for forbidden in (secret_key, nested_key, secret_val):
        assert forbidden not in cap_json.out
        assert forbidden not in cap_json.err
    payload = json.loads(cap_json.out)
    fields = [iss["field"] for iss in payload["issues"]]
    assert "<redacted_key>" in fields
    assert "mcp.<redacted_key>" in fields

    rc_text = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict"])
    assert rc_text == 1
    cap_text = capsys.readouterr()
    for forbidden in (secret_key, nested_key, secret_val):
        assert forbidden not in cap_text.out
        assert forbidden not in cap_text.err

    assert _snapshot_tree(tmp_path) == before
    assert not (rig_dir / "queue.db").exists()


@pytest.mark.parametrize("rig_dir", [None, "/tmp/custom_rig"])
@pytest.mark.parametrize(
    ("tail", "expected_json", "expected_strict"),
    [
        (["check"], False, False),
        (["check", "--json"], True, False),
        (["check", "--strict"], False, True),
        (["check", "--strict", "--json"], True, True),
        (["check", "--json", "--strict"], True, True),
    ],
)
def test_fast_path_parser_parity_for_policy_check(
    rig_dir: str | None,
    tail: list[str],
    expected_json: bool,
    expected_strict: bool,
) -> None:
    """_fast_parse_policy, try_fast_stateless_argv, build_parser(), and build_single_stateless_parser('policy') match."""
    fast_ns = _fast_parse_policy(rig_dir, tail)
    assert fast_ns is not None
    assert fast_ns.json is expected_json
    assert fast_ns.strict is expected_strict

    argv = (["--rig-dir", rig_dir] if rig_dir is not None else []) + ["policy", *tail]
    stateless_argv_ns = try_fast_stateless_argv(argv)
    assert stateless_argv_ns is not None

    full_ns = cli.build_parser().parse_args(argv)
    single_ns = build_single_stateless_parser("policy").parse_args(argv)

    assert vars(fast_ns) == vars(full_ns)
    assert vars(fast_ns) == vars(single_ns)
    assert vars(stateless_argv_ns) == vars(full_ns)


@pytest.mark.parametrize(
    "tail",
    [
        ["diff", "--profile", "solo", "--strict"],
        ["diff", "--profile", "enterprise", "--strict", "--json"],
        ["apply", "--profile", "solo", "--dry-run", "--strict"],
        ["apply", "--profile", "team", "--strict", "--json"],
        ["explain", "invalid_budgets", "--strict"],
        ["explain", "--list", "--strict"],
        ["explain", "--list", "--strict", "--json"],
    ],
)
def test_strict_rejected_on_non_check_policy_subcommands(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], tail: list[str]
) -> None:
    """--strict on policy diff/apply/explain returns None from fast parser and fails via CLI."""
    rig_dir = tmp_path / ".stigmerig"
    _write_rig(rig_dir, {"enforce_code_health": True})

    assert _fast_parse_policy(str(rig_dir), tail) is None
    argv = ["--rig-dir", str(rig_dir), "policy", *tail]
    assert try_fast_stateless_argv(argv) is None

    with pytest.raises(SystemExit) as exc_info:
        cli.main(argv)
    assert exc_info.value.code != 0
    captured = capsys.readouterr()
    assert "--strict" in captured.err


def test_guide_policy_topic_includes_strict_and_l1_budget(tmp_path: Path) -> None:
    """GUIDE_TOPICS['policy'] documents --strict while L1 guide stays <= 250 tokens."""
    policy_topic = GUIDE_TOPICS["policy"]
    assert "stigmerig policy check --strict --json" in policy_topic["commands"]
    assert "--strict" in policy_topic["flags"]
    assert "strict" in policy_topic["json_keys"]

    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    l1_text = render_guide(rig_dir=rig_dir, tier="L1")
    assert estimate_text_tokens(l1_text)["estimated_tokens_composite"] <= 250

    l2_policy = render_guide(rig_dir=rig_dir, topic="policy")
    assert "stigmerig policy check --strict --json" in l2_policy
    assert "--strict" in l2_policy


def test_run_policy_command_backward_compat_without_strict_or_subcommand(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """run_policy_command(SimpleNamespace(json=False), rig_dir) works without strict or subcommand."""
    rig_pass = tmp_path / "pass" / ".stigmerig"
    _write_rig(rig_pass, {"enforce_code_health": True})
    assert run_policy_command(SimpleNamespace(json=False), rig_pass) == 0
    assert "Policy Check: PASS (exit=0," in capsys.readouterr().out

    rig_warn = tmp_path / "warn" / ".stigmerig"
    _write_rig(rig_warn, {"budgets": {}})
    assert run_policy_command(SimpleNamespace(json=False), rig_warn) == 0
    assert "Policy Check: WARN (exit=0," in capsys.readouterr().out

    rig_fail = tmp_path / "fail" / ".stigmerig"
    _write_rig(rig_fail, {"unknown_legacy_key": True})
    assert run_policy_command(SimpleNamespace(json=False), rig_fail) == 1
    assert "Policy Check: FAIL (exit=1," in capsys.readouterr().out

    rig_missing = tmp_path / "missing" / ".stigmerig"
    rig_missing.mkdir(parents=True, exist_ok=True)
    assert run_policy_command(SimpleNamespace(json=False), rig_missing) == 2
    assert "missing_rig_json" in capsys.readouterr().out
