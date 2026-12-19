"""Hermetic unit tests for Cycle 29 Track B escalation_posture in policy validation."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import policy as policy_mod  # noqa: E402
from stigmerig.policy import summarize_escalation_posture, validate_rig_policy  # noqa: E402
from stigmerig.ui_actions import build_policy_payload  # noqa: E402


def _write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2) + "\n"
    path.write_text(text, encoding="utf-8")
    return path


def _clear_chain_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("STIGMERIG_POLICY_CHAIN", "STIGMERIG_ORG_POLICY", "STIGMERIG_TEAM_POLICY"):
        monkeypatch.delenv(var, raising=False)


def _synthetic_markers() -> dict[str, str]:
    return {
        "tag": "tag_" + "marker_" + "alpha1",
        "imm_glob": "imm_" + "glob_" + "secret/**",
        "ask_glob": "ask_" + "glob_" + "gate/**",
        "team": "team:team_" + "marker_" + "beta2",
        "member": "human:user_" + "marker_" + "gamma3",
    }


def test_default_rig_escalation_posture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Default rig without policy.lock.json or escalation_policy reports default non-degraded posture."""
    _clear_chain_env(monkeypatch)
    rig_dir = tmp_path / "default_ws" / ".stigmerig"
    _write_json(rig_dir / "rig.json", {"version": "0.3.4"})

    res = validate_rig_policy(rig_dir)
    assert res["ok"] is True
    assert res["summary"]["policy_lock_configured"] is False
    assert res["summary"]["escalation_configured"] is False

    posture = res["escalation_posture"]
    assert posture["status"] == "default"
    assert posture["degraded"] is False
    assert posture["policy_lock_configured"] is False
    assert posture["require_verified_principal"] is False
    assert len(posture["policy_sha256_prefix"]) == 16


def test_locked_rig_escalation_posture_and_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Locked rig reports locked posture counts and never echoes raw tag/glob/member markers."""
    _clear_chain_env(monkeypatch)
    m = _synthetic_markers()
    rig_dir = tmp_path / "locked_ws" / ".stigmerig"
    _write_json(
        rig_dir / "rig.json",
        {
            "version": "0.3.4",
            "require_verified_principal": True,
            "immutable_tags": [m["tag"]],
            "immutable_globs": [m["imm_glob"]],
            "always_ask_globs": [m["ask_glob"]],
            "team_members": {m["team"]: [m["member"]]},
        },
    )
    _write_json(rig_dir / "policy.lock.json", {"require_verified_principal": True})

    res = validate_rig_policy(rig_dir)
    assert res["ok"] is True
    assert res["summary"]["policy_lock_configured"] is True
    assert res["summary"]["escalation_configured"] is True

    posture = res["escalation_posture"]
    assert posture["status"] == "locked"
    assert posture["degraded"] is False
    assert posture["policy_lock_configured"] is True
    assert posture["require_verified_principal"] is True
    assert posture["immutable_tags_count"] == 1
    assert posture["immutable_globs_count"] == 1
    assert posture["always_ask_globs_count"] == 1
    assert posture["team_members_count"] == 1
    assert len(posture["policy_sha256_prefix"]) == 16

    serialized = json.dumps(res)
    for raw_val in m.values():
        assert raw_val not in serialized


def test_locked_rig_via_verified_principal_without_lockfile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """require_verified_principal=True locks posture even when policy.lock.json is absent."""
    _clear_chain_env(monkeypatch)
    rig_dir = tmp_path / "vp_only" / ".stigmerig"
    _write_json(rig_dir / "rig.json", {"version": "0.3.4", "require_verified_principal": True})

    res = validate_rig_policy(rig_dir)
    assert res["summary"]["policy_lock_configured"] is False
    assert res["summary"]["escalation_configured"] is True
    assert res["escalation_posture"]["status"] == "locked"
    assert res["escalation_posture"]["degraded"] is False


def test_invalid_lock_missing_rig_and_floor_mismatch_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Corrupt policy.lock.json, missing rig.json, and floor mismatch fail closed with invalid posture."""
    _clear_chain_env(monkeypatch)

    rig_corrupt = tmp_path / "corrupt" / ".stigmerig"
    _write_json(rig_corrupt / "rig.json", {"version": "0.3.4"})
    _write_json(rig_corrupt / "policy.lock.json", "{corrupt-json")
    p_corrupt = summarize_escalation_posture(rig_corrupt)
    assert p_corrupt["status"] == "invalid"
    assert p_corrupt["degraded"] is True
    assert p_corrupt["policy_sha256_prefix"] == ""

    rig_missing = tmp_path / "missing" / ".stigmerig"
    rig_missing.mkdir(parents=True)
    p_missing = summarize_escalation_posture(rig_missing)
    assert p_missing["status"] == "invalid"
    assert p_missing["degraded"] is True
    assert p_missing["policy_sha256_prefix"] == ""

    ws_floor = tmp_path / "floor"
    rig_floor = ws_floor / ".stigmerig"
    _write_json(rig_floor / "rig.json", {"version": "0.3.4"})
    _write_json(ws_floor / "org.json", {"default_expires_days": 14})
    _write_json(rig_floor / "policy.lock.json", {"policy_chain": ["org.json"], "floor_sha256": "0" * 64})
    p_floor = summarize_escalation_posture(rig_floor)
    assert p_floor["status"] == "invalid"
    assert p_floor["degraded"] is True
    assert p_floor["policy_sha256_prefix"] == ""


def test_build_policy_payload_degraded_includes_invalid_posture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Degraded build_policy_payload fallback includes invalid degraded escalation_posture."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)

    def _boom(_rig: Path | str, **_kwargs: Any) -> dict[str, Any]:
        raise OSError("simulated io failure")

    monkeypatch.setattr(policy_mod, "validate_rig_policy", _boom)
    code, payload = build_policy_payload(rig_dir)
    assert code == 200
    assert payload["degraded"] is True
    posture = payload["escalation_posture"]
    assert posture["status"] == "invalid"
    assert posture["degraded"] is True
    assert posture["policy_sha256_prefix"] == ""
