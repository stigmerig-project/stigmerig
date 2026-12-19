"""Hermetic unit tests for fail-closed escalation policy and policy.lock.json validation."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig import gate as gate_mod  # noqa: E402
from stigmerig import policy as policy_mod  # noqa: E402
from stigmerig.doctor import run_rig_doctor  # noqa: E402
from stigmerig.gate import run_gate  # noqa: E402
from stigmerig.policy import explain_policy_code, validate_rig_policy  # noqa: E402

_INVALID_SCALAR_CASES = [
    (key, bad_val)
    for key in ("default_expires_days", "max_delegated_fan_in", "approval_threshold")
    for bad_val in (True, False, 0, -1, 365001, 1.5, "30")
] + [("require_verified_principal", bad_val) for bad_val in ("false", "true", 1)]


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2) + "\n"
    path.write_text(text, encoding="utf-8")
    return path


def _issue_codes(result: Dict[str, Any]) -> list[str]:
    return [item["code"] for item in result["issues"]]


def _clear_chain_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("STIGMERIG_POLICY_CHAIN", "STIGMERIG_ORG_POLICY", "STIGMERIG_TEAM_POLICY"):
        monkeypatch.delenv(var, raising=False)


def test_policy_escalation_valid_top_and_nested_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Valid top-level and nested escalation_policy configs pass under normal and --strict checks."""
    valid_fields: Dict[str, Any] = {
        "default_expires_days": 30,
        "max_delegated_fan_in": 4,
        "require_verified_principal": True,
        "approval_threshold": 2,
        "team_members": {"team:platform": ["human:alice", "agent:coder"]},
        "immutable_tags": ["prod-critical"],
        "immutable_globs": ["infra/**"],
        "always_ask_globs": ["db/migrations/**"],
    }
    rig_top = tmp_path / "top" / ".stigmerig"
    rig_nested = tmp_path / "nested" / ".stigmerig"
    _write_json(rig_top / "rig.json", {"version": "0.3.4", **valid_fields})
    _write_json(rig_nested / "rig.json", {"version": "0.3.4", "escalation_policy": valid_fields})

    for rig_dir in (rig_top, rig_nested):
        res = validate_rig_policy(rig_dir, strict=True)
        assert res["ok"] is True
        assert res["exit_code"] == 0
        assert res["status"] == "PASS"
        assert res["issues"] == []

        rc = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict", "--json"])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["status"] == "PASS"
        assert payload["exit_code"] == 0
        assert payload["strict"] is True


@pytest.mark.parametrize(("field", "bad_value"), _INVALID_SCALAR_CASES)
def test_policy_escalation_invalid_scalars_and_bools_fail_closed(
    tmp_path: Path, field: str, bad_value: Any
) -> None:
    """Invalid int bounds, bools for ints, and non-bool require_verified_principal fail closed."""
    for idx, cfg in enumerate(({field: bad_value}, {"escalation_policy": {field: bad_value}})):
        rig_dir = tmp_path / f"case_{idx}" / ".stigmerig"
        _write_json(rig_dir / "rig.json", cfg)
        res = validate_rig_policy(rig_dir)
        assert res["ok"] is False
        assert res["exit_code"] == 1
        assert res["status"] == "FAIL"
        assert "invalid_escalation_policy" in _issue_codes(res)


def test_policy_escalation_invalid_lists_teams_and_unknown_nested_keys_redacted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Invalid list/team shapes fail closed and unknown nested secret keys are redacted."""
    rig_dir = tmp_path / ".stigmerig"
    invalid_payloads: list[Dict[str, Any]] = [
        {"immutable_tags": "prod"},
        {"immutable_globs": [""]},
        {"always_ask_globs": ["src/\x00bad"]},
        {"team_members": ["team:ops"]},
        {"team_members": {"team:ops": ["bogus:alice"]}},
        {"escalation_policy": {"team_members": {"bogus:ops": ["human:alice"]}}},
    ]
    for cfg in invalid_payloads:
        _write_json(rig_dir / "rig.json", cfg)
        res = validate_rig_policy(rig_dir)
        assert res["exit_code"] == 1
        assert "invalid_escalation_policy" in _issue_codes(res)

    secret_key = "SK_FAKE_" + "HIGH_ENTROPY_998877665544332211"
    secret_val = "ghp_" + "9" * 36
    _write_json(rig_dir / "rig.json", {"escalation_policy": {secret_key: secret_val}})
    rc = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert rc == 1
    assert secret_key not in out
    assert secret_val not in out
    assert payload["issues"] == [
        {
            "level": "FAIL",
            "code": "unknown_policy_key",
            "field": "escalation_policy.<redacted_key>",
            "message": "Unknown key 'escalation_policy.<redacted_key>'",
        }
    ]


def test_policy_escalation_shadowing_warns_and_strict_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Conflicting top-level vs escalation_policy key emits WARN and exits 1 under --strict."""
    rig_dir = tmp_path / ".stigmerig"
    _write_json(
        rig_dir / "rig.json",
        {"default_expires_days": 14, "escalation_policy": {"default_expires_days": 30}},
    )

    res = validate_rig_policy(rig_dir)
    assert res["ok"] is True
    assert res["exit_code"] == 0
    assert res["status"] == "WARN"
    assert [i["level"] for i in res["issues"]] == ["WARN"]
    assert _issue_codes(res) == ["escalation_key_shadowed"]

    strict_res = validate_rig_policy(rig_dir, strict=True)
    assert strict_res["ok"] is False
    assert strict_res["exit_code"] == 1
    assert strict_res["status"] == "WARN"

    rc = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--strict", "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["exit_code"] == 1
    assert payload["ok"] is False
    assert _issue_codes(payload) == ["escalation_key_shadowed"]


def test_policy_lock_json_floor_sha256_valid_mismatch_missing_chain_and_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """policy.lock.json validates CRLF floor_sha256, mismatch, missing chain, malformed JSON, and symlink."""
    _clear_chain_env(monkeypatch)
    ws = tmp_path / "ws"
    rig_dir = ws / ".stigmerig"
    _write_json(rig_dir / "rig.json", {"version": "0.3.4"})

    layer_path = ws / "org_floor.json"
    layer_bytes = (
        json.dumps({"default_expires_days": 14}, indent=2).replace("\n", "\r\n").encode("utf-8")
        + b"\r\n"
    )
    layer_path.write_bytes(layer_bytes)
    floor_sha = hashlib.sha256(layer_bytes).hexdigest()

    lock_path = _write_json(
        rig_dir / "policy.lock.json",
        {"policy_chain": ["org_floor.json"], "floor_sha256": floor_sha},
    )
    res_ok = validate_rig_policy(rig_dir)
    assert res_ok["ok"] is True
    assert res_ok["exit_code"] == 0
    assert res_ok["status"] == "PASS"

    _write_json(lock_path, {"policy_chain": ["org_floor.json"], "floor_sha256": "0" * 64})
    res_mismatch = validate_rig_policy(rig_dir)
    assert res_mismatch["exit_code"] == 1
    assert "policy_floor_mismatch" in _issue_codes(res_mismatch)

    _write_json(lock_path, {"floor_sha256": floor_sha})
    res_no_chain = validate_rig_policy(rig_dir)
    assert res_no_chain["exit_code"] == 1
    assert "policy_floor_mismatch" in _issue_codes(res_no_chain)

    _write_json(lock_path, "{not-valid-json")
    res_bad = validate_rig_policy(rig_dir)
    assert res_bad["exit_code"] == 1
    assert "invalid_policy_lock" in _issue_codes(res_bad)

    _write_json(lock_path, {"policy_chain": ["org_floor.json"], "floor_sha256": floor_sha})
    monkeypatch.setattr(policy_mod, "_is_reparse_link", lambda p: p == lock_path)
    res_sym = validate_rig_policy(rig_dir)
    assert res_sym["exit_code"] == 1
    assert "policy_symlink_blocked" in _issue_codes(res_sym)


def test_policy_explain_covers_all_new_codes_and_gate_doctor_propagation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """All 4 new codes resolve via explain and invalid escalation config propagates to doctor & gate."""
    new_codes = (
        "invalid_escalation_policy",
        "escalation_key_shadowed",
        "invalid_policy_lock",
        "policy_floor_mismatch",
    )
    for code in new_codes:
        direct = explain_policy_code(code)
        assert direct["ok"] is True
        assert direct["exit_code"] == 0
        assert direct["code"] == code

        rc = cli.main(["policy", "explain", code, "--json"])
        assert rc == 0
        assert json.loads(capsys.readouterr().out) == direct

    ws_root = tmp_path / "repo"
    rig_dir = ws_root / ".stigmerig"
    _write_json(rig_dir / "rig.json", {"default_expires_days": 0})
    _write_json(rig_dir / "traps.json", {"version": 1, "traps": []})
    (ws_root / "app.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")
    monkeypatch.chdir(ws_root)
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])

    doc_rep = run_rig_doctor(rig_dir)
    doc_codes = [item["code"] for item in doc_rep["policy_and_hygiene"]["issues"]]
    assert doc_rep["policy_and_hygiene"]["status"] == "FAIL"
    assert "invalid_escalation_policy" in doc_codes

    gate_rep = run_gate(rig_dir, mode="changed", policy_check=True)
    gate_codes = [item["code"] for item in gate_rep["policy"]["issues"]]
    assert gate_rep["ok"] is False
    assert gate_rep["gates"]["policy"] is False
    assert "invalid_escalation_policy" in gate_codes
