"""Hermetic unit tests for Cycle 18 Track A: `stigmerig gate --policy-check`."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig import gate as gate_mod  # noqa: E402
from stigmerig import gate_blob_cache  # noqa: E402
from stigmerig import policy as policy_mod  # noqa: E402
from stigmerig.cli import build_parser  # noqa: E402
from stigmerig.cli_dispatch import (  # noqa: E402
    _fast_parse_gate,
    build_single_stateless_parser,
    try_fast_stateless_argv,
)
from stigmerig.gate import run_gate  # noqa: E402

_EXPECTED_DEFAULT_KEYS = frozenset(
    {"ok", "mode", "scanned_files", "gates", "high_friction_matches", "violations", "next_action"}
)
_EXPECTED_DEFAULT_GATES = frozenset({"secrets", "traps", "health_diff", "test_lock", "high_friction"})


@pytest.fixture(autouse=True)
def _clear_ci_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure CI=true on GitHub Actions does not bypass gate blob cache assertions."""
    monkeypatch.delenv("CI", raising=False)


def _setup_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    rig_cfg: Dict[str, Any] | None = None,
) -> Tuple[Path, Path]:
    ws_root = tmp_path / "repo"
    rig_dir = ws_root / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    if rig_cfg is not None:
        (rig_dir / "rig.json").write_text(json.dumps(rig_cfg, indent=2) + "\n", encoding="utf-8")
    else:
        (rig_dir / "rig.json").write_text(json.dumps({"version": "0.3.4"}, indent=2) + "\n", encoding="utf-8")
    (rig_dir / "traps.json").write_text(json.dumps({"version": 1, "traps": []}, indent=2) + "\n", encoding="utf-8")
    (ws_root / "app.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    monkeypatch.chdir(ws_root)
    return ws_root, rig_dir


def _run_cli_in_cwd(argv: List[str]) -> Tuple[int, str, str]:
    out_buf, err_buf = io.StringIO(), io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = cli.main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


def test_gate_default_isolation_skips_policy_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """run_gate(..., policy_check=False) keeps 7-key/5-gate schema and never calls validate_rig_policy."""
    _ws_root, rig_dir = _setup_workspace(tmp_path, monkeypatch, {"budgets": {"max_tokens": -1}})
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])

    calls = {"count": 0}

    def _boom(_rig_dir: Any) -> Dict[str, Any]:
        calls["count"] += 1
        raise AssertionError("validate_rig_policy must not be called when policy_check=False")

    monkeypatch.setattr(policy_mod, "validate_rig_policy", _boom)

    report = run_gate(rig_dir, mode="changed", policy_check=False)
    assert calls["count"] == 0
    assert set(report.keys()) == _EXPECTED_DEFAULT_KEYS
    assert set(report["gates"].keys()) == _EXPECTED_DEFAULT_GATES
    assert "policy" not in report
    assert "policy" not in report["gates"]
    assert report["ok"] is True

    rc, out, err = _run_cli_in_cwd(["--rig-dir", str(rig_dir), "gate", "--changed", "--json"])
    assert rc == 0
    assert err == ""
    payload = json.loads(out)
    assert set(payload.keys()) == _EXPECTED_DEFAULT_KEYS
    assert set(payload["gates"].keys()) == _EXPECTED_DEFAULT_GATES
    assert calls["count"] == 0


@pytest.mark.parametrize("mode", ["changed", "staged", "full"])
def test_gate_policy_check_pass_matrix_across_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """Valid rig.json with --policy-check returns exit 0, ok=True, gates['policy']=True, status='PASS'."""
    _ws_root, rig_dir = _setup_workspace(tmp_path, monkeypatch, {"version": "0.3.4"})
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])

    rc, out, err = _run_cli_in_cwd(["--rig-dir", str(rig_dir), "gate", f"--{mode}", "--policy-check", "--json"])
    assert rc == 0
    assert err == ""
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["mode"] == mode
    assert payload["gates"]["policy"] is True
    assert payload["violations"] == []
    assert payload["policy"]["ok"] is True
    assert payload["policy"]["status"] == "PASS"
    assert payload["policy"]["exit_code"] == 0
    assert payload["policy"]["issues"] == []


@pytest.mark.parametrize("mode", ["changed", "staged", "full"])
def test_gate_policy_check_warn_matrix_across_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """Warning-only rig.json returns exit 0, ok=True, status='WARN', policy=WARN text, and stripped issues."""
    _ws_root, rig_dir = _setup_workspace(tmp_path, monkeypatch, {"budgets": {}})
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])

    rc_json, out_json, err_json = _run_cli_in_cwd(
        ["--rig-dir", str(rig_dir), "gate", f"--{mode}", "--policy-check", "--json"]
    )
    assert rc_json == 0
    assert err_json == ""
    payload = json.loads(out_json)
    assert payload["ok"] is True
    assert payload["mode"] == mode
    assert payload["gates"]["policy"] is True
    assert payload["violations"] == []
    assert payload["policy"]["ok"] is True
    assert payload["policy"]["status"] == "WARN"
    assert len(payload["policy"]["issues"]) == 1
    issue = payload["policy"]["issues"][0]
    assert set(issue.keys()) == {"level", "code", "field"}
    assert "message" not in issue
    assert issue == {"level": "WARN", "code": "empty_budgets", "field": "budgets"}

    rc_txt, out_txt, err_txt = _run_cli_in_cwd(
        ["--rig-dir", str(rig_dir), "gate", f"--{mode}", "--policy-check"]
    )
    assert rc_txt == 0
    assert err_txt == ""
    assert "GATE [PASS]" in out_txt
    assert "policy=WARN" in out_txt


@pytest.mark.parametrize("mode", ["changed", "staged", "full"])
@pytest.mark.parametrize(
    ("bad_cfg", "expected_code"),
    [
        ({"unknown_policy_key": True}, "unknown_policy_key"),
        ({"budgets": {"max_tokens": -1}}, "invalid_budgets"),
    ],
)
def test_gate_policy_check_fail_matrix_across_modes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    bad_cfg: Dict[str, Any],
    expected_code: str,
) -> None:
    """Failing policy returns exit 1, ok=False, gates['policy']=False, status='FAIL', and policy violation."""
    _ws_root, rig_dir = _setup_workspace(tmp_path, monkeypatch, bad_cfg)
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])

    rc, out, err = _run_cli_in_cwd(["--rig-dir", str(rig_dir), "gate", f"--{mode}", "--policy-check", "--json"])
    assert rc == 1
    assert err == ""
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["mode"] == mode
    assert payload["gates"]["policy"] is False
    assert payload["policy"]["ok"] is False
    assert payload["policy"]["status"] == "FAIL"
    assert any(i["code"] == expected_code for i in payload["policy"]["issues"])
    policy_viols = [v for v in payload["violations"] if v.get("gate") == "policy"]
    assert len(policy_viols) >= 1
    assert policy_viols[0]["path"] == ".stigmerig/rig.json"


def test_gate_policy_check_fail_closed_missing_rig_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing rig.json fails closed with exit 1, valid JSON, and gates['policy']=False."""
    _ws_root, rig_dir = _setup_workspace(tmp_path, monkeypatch)
    (rig_dir / "rig.json").unlink()
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])

    rc, out, err = _run_cli_in_cwd(["--rig-dir", str(rig_dir), "gate", "--changed", "--policy-check", "--json"])
    assert rc == 1
    assert err == ""
    assert "Traceback" not in out
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["gates"]["policy"] is False
    assert payload["policy"]["status"] == "FAIL"
    assert payload["policy"]["rig_json"] is False
    assert payload["policy"]["issues"] == [{"level": "FAIL", "code": "missing_rig_json", "field": "rig.json"}]
    assert any(v.get("gate") == "policy" for v in payload["violations"])


def test_gate_policy_check_fail_closed_symlinked_rig_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Symlinked/reparse rig.json fails closed with exit 1, valid JSON, and policy_symlink_blocked."""
    _ws_root, rig_dir = _setup_workspace(tmp_path, monkeypatch)
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])
    monkeypatch.setattr(policy_mod, "_is_reparse_link", lambda p: Path(p).name == "rig.json")

    rc, out, err = _run_cli_in_cwd(["--rig-dir", str(rig_dir), "gate", "--changed", "--policy-check", "--json"])
    assert rc == 1
    assert err == ""
    assert "Traceback" not in out
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["gates"]["policy"] is False
    assert payload["policy"]["status"] == "FAIL"
    assert payload["policy"]["rig_json"] is False
    assert payload["policy"]["issues"] == [{"level": "FAIL", "code": "policy_symlink_blocked", "field": "rig.json"}]
    assert any(v.get("gate") == "policy" for v in payload["violations"])


def test_gate_policy_check_fail_closed_malformed_json_no_canary_echo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Malformed rig.json fails closed with exit 1, valid JSON, and zero canary echo."""
    _ws_root, rig_dir = _setup_workspace(tmp_path, monkeypatch)
    canary = "ghp_" + "MalformedJsonCanary9876543210"
    (rig_dir / "rig.json").write_text("{not_valid_json: " + canary, encoding="utf-8")
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])

    rc, out, err = _run_cli_in_cwd(["--rig-dir", str(rig_dir), "gate", "--changed", "--policy-check", "--json"])
    assert rc == 1
    assert err == ""
    assert "Traceback" not in out
    assert canary not in out
    assert canary not in err
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["gates"]["policy"] is False
    assert payload["policy"]["status"] == "FAIL"
    assert payload["policy"]["rig_json"] is False
    assert payload["policy"]["issues"] == [{"level": "FAIL", "code": "invalid_rig_json", "field": "rig.json"}]
    assert any(v.get("gate") == "policy" for v in payload["violations"])


def test_gate_policy_check_fail_closed_broken_extra_patterns_regex_no_canary_echo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Broken secrets.extra_patterns regex fails closed with exit 1, valid JSON, and zero canary/regex echo."""
    canary = "ghp_" + "RegexCanarySecret1234567890"
    broken_regex = "[unclosed_" + canary
    bad_cfg = {
        "secrets": {
            "extra_patterns": [
                {"pattern": broken_regex, "description": "desc_" + canary},
            ]
        }
    }
    _ws_root, rig_dir = _setup_workspace(tmp_path, monkeypatch, bad_cfg)
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])

    rc, out, err = _run_cli_in_cwd(["--rig-dir", str(rig_dir), "gate", "--changed", "--policy-check", "--json"])
    assert rc == 1
    assert err == ""
    assert "Traceback" not in out
    assert canary not in out
    assert broken_regex not in out
    assert canary not in err
    assert broken_regex not in err
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["gates"]["policy"] is False
    assert payload["policy"]["status"] == "FAIL"
    assert payload["policy"]["issues"] == [{"level": "FAIL", "code": "invalid_core_policy", "field": "rig.json"}]
    assert any(v.get("gate") == "policy" for v in payload["violations"])


@pytest.mark.parametrize(
    "tail",
    [
        [],
        ["--changed", "--json", "--compact", "--policy-check"],
        ["--staged", "--policy-check", "--json"],
        ["--full", "--policy-check", "--entropy", "--progress", "--task", "TSK-42"],
    ],
)
def test_gate_policy_check_fast_path_parser_parity(tail: List[str]) -> None:
    """_fast_parse_gate, try_fast_stateless_argv, build_parser, and build_single_stateless_parser agree."""
    rig_dir = ".stigmerig"
    argv = ["--rig-dir", rig_dir, "gate", *tail]

    ns_fast_helper = _fast_parse_gate(rig_dir, tail)
    ns_fast_argv = try_fast_stateless_argv(argv)
    ns_full = build_parser().parse_args(argv)
    ns_single = build_single_stateless_parser("gate").parse_args(argv)

    assert ns_fast_helper is not None
    assert ns_fast_argv is not None
    assert vars(ns_fast_helper) == vars(ns_fast_argv)
    assert vars(ns_fast_argv) == vars(ns_full)
    assert vars(ns_single) == vars(ns_full)


def test_gate_policy_check_compact_json_single_line_and_scan_cache_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--json --compact emits single-line JSON and toggling policy_check leaves gate_blob_cache unchanged."""
    _ws_root, rig_dir = _setup_workspace(tmp_path, monkeypatch, {"version": "0.3.4"})
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])

    res_no_policy = run_gate(rig_dir, mode="changed", policy_check=False)
    assert res_no_policy["ok"] is True
    cache_path = gate_blob_cache.cache_file_path(rig_dir.resolve())
    assert cache_path.is_file()
    before_bytes = cache_path.read_bytes()
    before_cache = json.loads(before_bytes.decode("utf-8"))
    assert "policy" not in cache_path.read_text(encoding="utf-8")

    rc_pass, out_pass, err_pass = _run_cli_in_cwd(
        ["--rig-dir", str(rig_dir), "gate", "--changed", "--policy-check", "--json", "--compact"]
    )
    assert rc_pass == 0
    assert err_pass == ""
    stripped_pass = out_pass.strip()
    assert len(stripped_pass.splitlines()) == 1
    assert "\n" not in stripped_pass
    payload_pass = json.loads(stripped_pass)
    assert payload_pass["ok"] is True
    assert payload_pass["gates"]["policy"] is True
    assert payload_pass["policy"]["status"] == "PASS"

    after_bytes = cache_path.read_bytes()
    assert after_bytes == before_bytes
    after_cache = json.loads(after_bytes.decode("utf-8"))
    assert after_cache["config_digest"] == before_cache["config_digest"]
