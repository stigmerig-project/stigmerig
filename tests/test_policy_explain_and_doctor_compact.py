"""Hermetic unit tests for Cycle 11 Track B: `policy explain` and `doctor --compact`."""

from __future__ import annotations

import json
import re
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.cli_dispatch import (  # noqa: E402
    _fast_parse_doctor,
    _fast_parse_policy,
    try_fast_stateless_argv,
)
from stigmerig.doctor import run_rig_doctor  # noqa: E402
from stigmerig.policy import _POLICY_EXPLANATIONS, explain_policy_code  # noqa: E402

COMPACT_DOCTOR_RE = re.compile(
    r"^DOCTOR \[(HEALTHY|WARN|CRITICAL)\] audit=(ok|fail) policy=(PASS|WARN|FAIL) "
    r"wip=\d+ expired=\d+ fail=\d+ warn=\d+ \(\d+\.\dms\)$"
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


def test_policy_explain_all_20_codes_and_case_whitespace_insensitivity(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """All 41 _POLICY_EXPLANATIONS codes return valid metadata and accept case/whitespace variants."""
    assert len(_POLICY_EXPLANATIONS) == 46

    for code in _POLICY_EXPLANATIONS:
        direct = explain_policy_code(code)
        assert direct["ok"] is True
        assert direct["exit_code"] == 0
        assert direct["code"] == code
        assert isinstance(direct["title"], str) and direct["title"].strip()
        assert direct["severity"] in {"FAIL", "WARN"}
        assert isinstance(direct["explanation"], str) and direct["explanation"].strip()
        assert isinstance(direct["fix_command"], str) and direct["fix_command"].strip()

        variant = f"  {code.upper()} \t"
        normalized = explain_policy_code(variant)
        assert normalized == direct

        cli_variant = f"  {code.upper()}  "
        rc = cli.main(["policy", "explain", cli_variant, "--json"])
        assert rc == 0
        captured = capsys.readouterr()
        assert captured.err == ""
        assert json.loads(captured.out) == direct


def test_policy_explain_text_and_json_for_fail_and_warn(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Text and --json output render accurately for both a FAIL code and a WARN code."""
    samples = [
        ("invalid_budgets", "FAIL"),
        ("code_health_disabled", "WARN"),
    ]
    for code, expected_severity in samples:
        expected = _POLICY_EXPLANATIONS[code]

        rc_text = cli.main(["policy", "explain", code])
        assert rc_text == 0
        cap_text = capsys.readouterr()
        assert cap_text.err == ""
        assert f"[{expected_severity}] {code}: {expected['title']}" in cap_text.out
        assert expected["explanation"] in cap_text.out
        assert f"Fix: {expected['fix_command']}" in cap_text.out

        rc_json = cli.main(["policy", "explain", code, "--json"])
        assert rc_json == 0
        cap_json = capsys.readouterr()
        assert cap_json.err == ""
        payload = json.loads(cap_json.out)
        assert payload == {
            "ok": True,
            "exit_code": 0,
            "code": code,
            "title": expected["title"],
            "severity": expected_severity,
            "explanation": expected["explanation"],
            "fix_command": expected["fix_command"],
        }


def test_policy_explain_unknown_code_exit_1_no_echo(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Unknown policy code exits 1 with error=unknown_policy_code and never echoes raw input."""
    fake_secret = "sk_fake_secret_token_998877"

    direct = explain_policy_code(fake_secret)
    assert direct["ok"] is False
    assert direct["exit_code"] == 1
    assert direct["error"] == "unknown_policy_code"
    assert fake_secret not in json.dumps(direct)

    rc_json = cli.main(["policy", "explain", fake_secret, "--json"])
    assert rc_json == 1
    cap_json = capsys.readouterr()
    assert fake_secret not in cap_json.out
    assert fake_secret not in cap_json.err
    payload = json.loads(cap_json.out)
    assert payload["ok"] is False
    assert payload["exit_code"] == 1
    assert payload["error"] == "unknown_policy_code"

    rc_text = cli.main(["policy", "explain", fake_secret])
    assert rc_text == 1
    cap_text = capsys.readouterr()
    assert fake_secret not in cap_text.out
    assert fake_secret not in cap_text.err
    assert "UNKNOWN" in cap_text.out

    blank = explain_policy_code("   ")
    assert blank["ok"] is False
    assert blank["exit_code"] == 1
    assert blank["error"] == "unknown_policy_code"


def test_fast_parse_policy_explain_valid_and_invalid() -> None:
    """_fast_parse_policy parses `explain <code> [--json]` and returns None on bad forms."""
    parsed_json = _fast_parse_policy(None, ["explain", "invalid_budgets", "--json"])
    assert parsed_json == SimpleNamespace(
        command="policy",
        subcommand="explain",
        code="invalid_budgets",
        list=False,
        rig_dir=None,
        json=True,
    )

    parsed_plain = _fast_parse_policy("/tmp/rig", ["explain", "invalid_budgets"])
    assert parsed_plain == SimpleNamespace(
        command="policy",
        subcommand="explain",
        code="invalid_budgets",
        list=False,
        rig_dir="/tmp/rig",
        json=False,
    )

    via_argv = try_fast_stateless_argv(["policy", "explain", "invalid_budgets", "--json"])
    assert via_argv == parsed_json

    invalid_tails = [
        ["explain"],
        ["explain", "--json"],
        ["explain", "invalid_budgets", "extra_code"],
        ["explain", "invalid_budgets", "--unknown"],
        ["explain", "--unknown", "invalid_budgets"],
        ["explain", "--profile", "solo"],
    ]
    for tail in invalid_tails:
        assert _fast_parse_policy(None, tail) is None
        assert try_fast_stateless_argv(["policy", *tail]) is None


def test_doctor_compact_regex_healthy_warn_critical(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`stigmerig doctor --compact` emits one line matching the compact contract across all states."""
    healthy_rig = _init_rig(tmp_path, "healthy", with_traps=True)
    capsys.readouterr()
    rc_healthy = cli.main(["--rig-dir", str(healthy_rig), "doctor", "--compact"])
    assert rc_healthy == 0
    out_healthy = capsys.readouterr().out.strip()
    assert len(out_healthy.splitlines()) == 1
    m_healthy = COMPACT_DOCTOR_RE.match(out_healthy)
    assert m_healthy is not None
    assert m_healthy.groups() == ("HEALTHY", "ok", "PASS")
    assert "fail=0 warn=0" in out_healthy

    warn_rig = _init_rig(tmp_path, "warn", with_traps=False)
    capsys.readouterr()
    rc_warn = cli.main(["--rig-dir", str(warn_rig), "doctor", "--compact"])
    assert rc_warn == 0
    out_warn = capsys.readouterr().out.strip()
    assert len(out_warn.splitlines()) == 1
    m_warn = COMPACT_DOCTOR_RE.match(out_warn)
    assert m_warn is not None
    assert m_warn.groups() == ("WARN", "ok", "WARN")
    assert "fail=0 warn=1" in out_warn

    critical_rig = tmp_path / "critical" / ".stigmerig"
    critical_rig.mkdir(parents=True, exist_ok=True)
    rc_critical = cli.main(["--rig-dir", str(critical_rig), "doctor", "--compact"])
    assert rc_critical == 1
    out_critical = capsys.readouterr().out.strip()
    assert len(out_critical.splitlines()) == 1
    m_critical = COMPACT_DOCTOR_RE.match(out_critical)
    assert m_critical is not None
    assert m_critical.group(1) == "CRITICAL"
    assert m_critical.group(2) == "fail"


def test_doctor_strict_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`doctor --strict` exits 0 on healthy, and exits 1 on both warn and critical."""
    healthy_rig = _init_rig(tmp_path, "strict_healthy", with_traps=True)
    warn_rig = _init_rig(tmp_path, "strict_warn", with_traps=False)
    critical_rig = tmp_path / "strict_critical" / ".stigmerig"
    critical_rig.mkdir(parents=True, exist_ok=True)
    capsys.readouterr()

    assert cli.main(["--rig-dir", str(healthy_rig), "doctor", "--strict"]) == 0
    assert cli.main(["--rig-dir", str(healthy_rig), "doctor", "--compact", "--strict"]) == 0

    assert cli.main(["--rig-dir", str(warn_rig), "doctor", "--compact"]) == 0
    assert cli.main(["--rig-dir", str(warn_rig), "doctor", "--strict"]) == 1
    assert cli.main(["--rig-dir", str(warn_rig), "doctor", "--compact", "--strict"]) == 1

    assert cli.main(["--rig-dir", str(critical_rig), "doctor", "--strict"]) == 1
    assert cli.main(["--rig-dir", str(critical_rig), "doctor", "--compact", "--strict"]) == 1
    capsys.readouterr()


def test_doctor_compact_and_json_mutually_exclusive(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Combining `--compact` and `--json` fails with a clear message mentioning `--compact`."""
    rig_dir = _init_rig(tmp_path, "exclusive", with_traps=True)
    capsys.readouterr()

    with pytest.raises(ValueError, match="--compact"):
        cli._run_doctor_cli(
            SimpleNamespace(rig_dir=str(rig_dir), json=True, compact=True, strict=False)
        )

    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--compact", "--json"])
    assert rc != 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "--compact" in captured.err


def test_fast_parse_doctor_flags() -> None:
    """_fast_parse_doctor cleanly parses --compact, --json, and --strict and rejects unknowns."""
    assert _fast_parse_doctor(None, []) == SimpleNamespace(
        command="doctor", rig_dir=None, output=None, json=False, compact=False, fix_preview=False, guided=False, fix=False, dry_run=False, check_skills=False, release_check=False, check_python_compat=False, markdown=False, strict=False
    )
    assert _fast_parse_doctor("/tmp/rig", ["--compact"]) == SimpleNamespace(
        command="doctor", rig_dir="/tmp/rig", output=None, json=False, compact=True, fix_preview=False, guided=False, fix=False, dry_run=False, check_skills=False, release_check=False, check_python_compat=False, markdown=False, strict=False
    )
    assert _fast_parse_doctor(None, ["--json", "--strict"]) == SimpleNamespace(
        command="doctor", rig_dir=None, output=None, json=True, compact=False, fix_preview=False, guided=False, fix=False, dry_run=False, check_skills=False, release_check=False, check_python_compat=False, markdown=False, strict=True
    )
    assert _fast_parse_doctor(None, ["--compact", "--strict"]) == SimpleNamespace(
        command="doctor", rig_dir=None, output=None, json=False, compact=True, fix_preview=False, guided=False, fix=False, dry_run=False, check_skills=False, release_check=False, check_python_compat=False, markdown=False, strict=True
    )
    assert try_fast_stateless_argv(["--rig-dir", "/tmp/rig", "doctor", "--compact", "--strict"]) == SimpleNamespace(
        command="doctor", rig_dir="/tmp/rig", output=None, json=False, compact=True, fix_preview=False, guided=False, fix=False, dry_run=False, check_skills=False, release_check=False, check_python_compat=False, markdown=False, strict=True
    )
    assert _fast_parse_doctor(None, ["--unknown-flag"]) is None
    assert _fast_parse_doctor(None, ["positional"]) is None


def test_doctor_compact_elapsed_under_150ms(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Wall-clock `doctor --compact` execution on an initialized healthy rig stays under 150 ms."""
    healthy_rig = _init_rig(tmp_path, "perf", with_traps=True)
    capsys.readouterr()

    # Ensure lazy imports from doctor internals are already warm before measuring CLI latency.
    warm_report = run_rig_doctor(healthy_rig)
    assert warm_report["status"] == "healthy"

    t0 = time.perf_counter()
    rc = cli.main(["--rig-dir", str(healthy_rig), "doctor", "--compact"])
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    assert rc == 0
    out = capsys.readouterr().out.strip()
    assert COMPACT_DOCTOR_RE.match(out) is not None
    assert elapsed_ms < 150.0, f"doctor --compact took {elapsed_ms:.2f}ms (budget: <150ms)"
