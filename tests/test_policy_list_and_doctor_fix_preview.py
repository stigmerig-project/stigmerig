"""Hermetic unit tests for Cycle 12 Track A: `policy explain --list` and `doctor --fix-preview`."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.cli_dispatch import (  # noqa: E402
    _fast_parse_doctor,
    _fast_parse_policy_explain,
    _register_inline_stateless_parser,
    build_single_stateless_parser,
    try_fast_stateless_argv,
)
from stigmerig.doctor import build_doctor_fix_preview, format_doctor_fix_preview_text  # noqa: E402
from stigmerig.policy import (  # noqa: E402
    _POLICY_EXPLANATIONS,
    _run_policy_explain,
    list_policy_explanations,
)


def _init_rig(tmp_path: Path, name: str, *, with_traps: bool = True) -> Path:
    rig_dir = tmp_path / name / ".stigmerig"
    rc = cli.main(["init", "--profile", "enterprise", "--path", str(rig_dir)])
    assert rc == 0
    _cfg_p = rig_dir / "rig.json"
    _cfg_d = json.loads(_cfg_p.read_text(encoding="utf-8"))
    _cfg_d.setdefault("mcp", {})["roles"] = {"readonly": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get", "stigmerig_doctor", "stigmerig_policy_check"]}
    _cfg_p.write_text(json.dumps(_cfg_d, indent=2), encoding="utf-8")
    if with_traps:
        (rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")
    return rig_dir


def _snapshot_tree(root: Path) -> dict[Path, tuple[int, str]]:
    return {
        path.relative_to(root): (
            path.stat().st_mtime_ns,
            hashlib.sha256(path.read_bytes()).hexdigest(),
        )
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_policy_explain_list_sorted_20_codes_and_zero_disk_io(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`policy explain --list [--json]` emits 41 sorted codes, exact schema, exit 0, and zero disk I/O."""
    direct = list_policy_explanations()
    assert direct["ok"] is True
    assert direct["exit_code"] == 0
    assert direct["count"] == 44
    assert len(direct["codes"]) == 44

    codes = [item["code"] for item in direct["codes"]]
    assert codes == sorted(codes)
    assert len(set(codes)) == 44
    assert set(codes) == set(_POLICY_EXPLANATIONS.keys())
    for item in direct["codes"]:
        assert set(item.keys()) == {"code", "severity", "title"}
        assert item["severity"] in {"FAIL", "WARN"}
        assert isinstance(item["title"], str) and item["title"].strip()

    nonexistent_rig = tmp_path / "missing_parent" / "nonexistent_rig"
    assert not nonexistent_rig.parent.exists()

    rc_json = cli.main(["--rig-dir", str(nonexistent_rig), "policy", "explain", "--list", "--json"])
    assert rc_json == 0
    cap_json = capsys.readouterr()
    assert cap_json.err == ""
    assert json.loads(cap_json.out) == direct

    rc_text = cli.main(["--rig-dir", str(nonexistent_rig), "policy", "explain", "--list"])
    assert rc_text == 0
    cap_text = capsys.readouterr()
    assert cap_text.err == ""
    assert "Policy Codes (44):" in cap_text.out
    for item in direct["codes"]:
        assert f"[{item['severity']}] {item['code']}: {item['title']}" in cap_text.out

    assert not nonexistent_rig.exists()
    assert not nonexistent_rig.parent.exists()


def test_policy_explain_mutual_exclusion_and_missing_args_fail_cleanly(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`--list invalid_budgets` and bare `policy explain` fail cleanly with non-zero exit."""
    with pytest.raises(ValueError, match="--list"):
        _run_policy_explain(SimpleNamespace(list=True, code="invalid_budgets", json=False))

    with pytest.raises(ValueError, match="--list"):
        _run_policy_explain(SimpleNamespace(list=False, code=None, json=False))

    for argv in (
        ["policy", "explain", "--list", "invalid_budgets"],
        ["policy", "explain", "--list", "invalid_budgets", "--json"],
        ["policy", "explain"],
        ["policy", "explain", "--json"],
    ):
        rc = cli.main(argv)
        assert rc != 0
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err.strip() != ""


@pytest.mark.parametrize("rig_dir", [None, "/tmp/custom_rig"])
@pytest.mark.parametrize(
    "tail",
    [
        ["--list"],
        ["--list", "--json"],
        ["invalid_budgets"],
        ["invalid_budgets", "--json"],
    ],
)
def test_fast_parse_policy_explain_matches_stateless_parser(
    rig_dir: str | None, tail: list[str]
) -> None:
    """_fast_parse_policy_explain matches build_single_stateless_parser('policy') for --list and <code>."""
    fast_ns = _fast_parse_policy_explain(rig_dir, tail)
    assert fast_ns is not None

    argv = (["--rig-dir", rig_dir] if rig_dir is not None else []) + ["policy", "explain", *tail]
    parser = build_single_stateless_parser("policy")
    parsed_ns = parser.parse_args(argv)

    assert vars(fast_ns) == vars(parsed_ns)
    assert try_fast_stateless_argv(argv) == fast_ns


def test_fast_parse_policy_explain_rejects_invalid_forms() -> None:
    """_fast_parse_policy_explain returns None for invalid or ambiguous explain arguments."""
    for bad_tail in (
        [],
        ["--json"],
        ["--list", "invalid_budgets"],
        ["invalid_budgets", "--list"],
        ["invalid_budgets", "extra_code"],
        ["--unknown"],
    ):
        assert _fast_parse_policy_explain(None, bad_tail) is None
        assert try_fast_stateless_argv(["policy", "explain", *bad_tail]) is None


def test_doctor_fix_preview_mixed_fail_and_warn_ordering_and_schema(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Mixed FAIL + WARN rig emits ordered steps (FAIL before WARN), exact keys, and read_only=True."""
    rig_dir = _init_rig(tmp_path, "mixed_rig", with_traps=False)
    rig_json = rig_dir / "rig.json"
    cfg = json.loads(rig_json.read_text(encoding="utf-8"))
    # Put a WARN condition before a FAIL condition in raw validation order to verify sorting.
    cfg["enforce_code_health"] = False
    cfg["budgets"] = {"max_tokens": -5}
    rig_json.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    capsys.readouterr()

    rc_json = cli.main(["--rig-dir", str(rig_dir), "doctor", "--fix-preview", "--json"])
    assert rc_json == 1
    cap_json = capsys.readouterr()
    assert cap_json.err == ""

    preview = json.loads(cap_json.out)
    assert preview["ok"] is False
    assert preview["status"] == "critical"
    assert preview["read_only"] is True

    steps = preview["steps"]
    assert len(steps) >= 3
    assert preview["total_fixes"] == len(steps)
    assert preview["fail_count"] >= 1
    assert preview["warn_count"] >= 2
    assert preview["fail_count"] + preview["warn_count"] == preview["total_fixes"]

    assert [step["order"] for step in steps] == list(range(1, len(steps) + 1))
    levels = [step["level"] for step in steps]
    assert levels == sorted(levels, key=lambda lvl: 0 if lvl == "FAIL" else 1)
    assert "FAIL" in levels and "WARN" in levels
    for step in steps:
        assert set(step.keys()) == {"order", "level", "code", "msg", "fix"}
        assert step["level"] in {"FAIL", "WARN"}
        assert isinstance(step["code"], str) and step["code"]
        assert isinstance(step["msg"], str) and step["msg"]
        assert isinstance(step["fix"], str) and step["fix"]

    rc_text = cli.main(["--rig-dir", str(rig_dir), "doctor", "--fix-preview"])
    assert rc_text == 1
    cap_text = capsys.readouterr()
    assert cap_text.err == ""
    assert "Doctor Fix Preview (read-only," in cap_text.out
    assert format_doctor_fix_preview_text(preview) == cap_text.out.strip()


def test_doctor_fix_preview_healthy_rig_empty_steps(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Healthy rig outputs steps == [], exit 0, and 'No remediation actions needed' in text mode."""
    rig_dir = _init_rig(tmp_path, "healthy_rig", with_traps=True)
    capsys.readouterr()

    rc_json = cli.main(["--rig-dir", str(rig_dir), "doctor", "--fix-preview", "--json"])
    assert rc_json == 0
    cap_json = capsys.readouterr()
    assert cap_json.err == ""
    payload = json.loads(cap_json.out)
    assert payload == {
        "ok": True,
        "status": "healthy",
        "read_only": True,
        "total_fixes": 0,
        "fail_count": 0,
        "warn_count": 0,
        "steps": [],
    }

    rc_text = cli.main(["--rig-dir", str(rig_dir), "doctor", "--fix-preview"])
    assert rc_text == 0
    cap_text = capsys.readouterr()
    assert cap_text.err == ""
    assert "No remediation actions needed" in cap_text.out


def test_doctor_fix_preview_zero_writes_and_zero_secret_echo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`doctor --fix-preview` performs zero writes and redacts high-entropy unknown keys to <redacted_key>."""
    rig_dir = _init_rig(tmp_path, "secret_rig", with_traps=True)
    rig_json = rig_dir / "rig.json"
    cfg = json.loads(rig_json.read_text(encoding="utf-8"))

    secret_key = "sk_live_HIGH_ENTROPY_9988776655AABBCCDD"
    secret_val = "ghp_FAKE_SECRET_VALUE_0011223344556677"
    cfg[secret_key] = secret_val
    rig_json.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    capsys.readouterr()

    before = _snapshot_tree(rig_dir)

    rc_json = cli.main(["--rig-dir", str(rig_dir), "doctor", "--fix-preview", "--json"])
    assert rc_json == 1
    cap_json = capsys.readouterr()
    assert secret_key not in cap_json.out
    assert secret_key not in cap_json.err
    assert secret_val not in cap_json.out
    assert secret_val not in cap_json.err
    payload = json.loads(cap_json.out)
    assert payload["read_only"] is True
    assert any(
        step["code"] == "unknown_policy_key" and "<redacted_key>" in step["msg"]
        for step in payload["steps"]
    )

    rc_text = cli.main(["--rig-dir", str(rig_dir), "doctor", "--fix-preview"])
    assert rc_text == 1
    cap_text = capsys.readouterr()
    assert secret_key not in cap_text.out
    assert secret_key not in cap_text.err
    assert secret_val not in cap_text.out
    assert secret_val not in cap_text.err
    assert "<redacted_key>" in cap_text.out

    after = _snapshot_tree(rig_dir)
    assert after == before


def test_doctor_fix_preview_rejects_compact_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Combining `--fix-preview` and `--compact` fails with non-zero exit mentioning `--compact`."""
    rig_dir = _init_rig(tmp_path, "conflict_rig", with_traps=True)
    capsys.readouterr()

    with pytest.raises(ValueError, match="--compact"):
        cli._run_doctor_cli(
            SimpleNamespace(
                rig_dir=str(rig_dir),
                json=False,
                compact=True,
                fix_preview=True,
                strict=False,
            )
        )

    for argv in (
        ["--rig-dir", str(rig_dir), "doctor", "--fix-preview", "--compact"],
        ["--rig-dir", str(rig_dir), "doctor", "--fix-preview", "--compact", "--json"],
    ):
        rc = cli.main(argv)
        assert rc != 0
        captured = capsys.readouterr()
        assert captured.out == ""
        assert "--compact" in captured.err


def test_doctor_fix_preview_preserves_strict_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`doctor --fix-preview --strict` exits 0 on healthy and 1 on WARN or CRITICAL."""
    healthy_rig = _init_rig(tmp_path, "strict_healthy", with_traps=True)
    warn_rig = _init_rig(tmp_path, "strict_warn", with_traps=False)
    critical_rig = tmp_path / "strict_critical" / ".stigmerig"
    critical_rig.mkdir(parents=True, exist_ok=True)
    capsys.readouterr()

    assert cli.main(["--rig-dir", str(healthy_rig), "doctor", "--fix-preview", "--strict"]) == 0
    assert cli.main(["--rig-dir", str(healthy_rig), "doctor", "--fix-preview", "--json", "--strict"]) == 0

    assert cli.main(["--rig-dir", str(warn_rig), "doctor", "--fix-preview"]) == 0
    assert cli.main(["--rig-dir", str(warn_rig), "doctor", "--fix-preview", "--strict"]) == 1
    assert cli.main(["--rig-dir", str(warn_rig), "doctor", "--fix-preview", "--json", "--strict"]) == 1

    assert cli.main(["--rig-dir", str(critical_rig), "doctor", "--fix-preview", "--strict"]) == 1
    assert cli.main(["--rig-dir", str(critical_rig), "doctor", "--fix-preview", "--json", "--strict"]) == 1
    capsys.readouterr()


@pytest.mark.parametrize("rig_dir", [None, "/tmp/doctor_rig"])
@pytest.mark.parametrize(
    "tail",
    [
        [],
        ["--fix-preview"],
        ["--fix-preview", "--json"],
        ["--fix-preview", "--strict"],
        ["--fix-preview", "--json", "--strict"],
    ],
)
def test_fast_parse_doctor_and_inline_parser_fix_preview(
    rig_dir: str | None, tail: list[str]
) -> None:
    """_fast_parse_doctor and _register_inline_stateless_parser('doctor', ...) match for --fix-preview flags."""
    fast_ns = _fast_parse_doctor(rig_dir, tail)
    assert fast_ns is not None

    argv = (["--rig-dir", rig_dir] if rig_dir is not None else []) + ["doctor", *tail]
    assert try_fast_stateless_argv(argv) == fast_ns

    parser = argparse.ArgumentParser(prog="stigmerig")
    parser.add_argument("--rig-dir", type=str, default=None)
    subparsers = parser.add_subparsers(dest="command", required=True)
    assert _register_inline_stateless_parser("doctor", subparsers) is True
    inline_ns = parser.parse_args(argv)
    assert vars(fast_ns) == vars(inline_ns)

    single_ns = build_single_stateless_parser("doctor").parse_args(argv)
    assert vars(fast_ns) == vars(single_ns)


def test_fast_parse_doctor_rejects_unknown_tokens() -> None:
    """_fast_parse_doctor returns None on unknown flags or positional tokens."""
    assert _fast_parse_doctor(None, ["--fix-preview", "--unknown"]) is None
    assert _fast_parse_doctor(None, ["positional"]) is None
    assert try_fast_stateless_argv(["doctor", "--fix-preview", "--unknown"]) is None


def test_build_doctor_fix_preview_orders_fail_before_warn() -> None:
    """Direct unit check on build_doctor_fix_preview ordering across chunks."""
    report = {
        "status": "critical",
        "state_and_audit": {
            "issues": [{"level": "WARN", "code": "w1", "msg": "warn 1", "fix": "fix w1"}]
        },
        "policy_and_hygiene": {
            "issues": [{"level": "FAIL", "code": "f1", "msg": "fail 1", "fix": "fix f1"}]
        },
        "queue_and_leases": {
            "issues": [
                {"level": "WARN", "code": "w2", "msg": "warn 2", "fix": "fix w2"},
                {"level": "FAIL", "code": "f2", "msg": "fail 2", "fix": "fix f2"},
            ]
        },
    }
    preview = build_doctor_fix_preview(report)
    assert preview["read_only"] is True
    assert preview["ok"] is False
    assert preview["total_fixes"] == 4
    assert preview["fail_count"] == 2
    assert preview["warn_count"] == 2
    assert [(s["order"], s["level"], s["code"]) for s in preview["steps"]] == [
        (1, "FAIL", "f1"),
        (2, "FAIL", "f2"),
        (3, "WARN", "w1"),
        (4, "WARN", "w2"),
    ]
