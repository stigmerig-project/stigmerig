"""Hermetic unit tests for opt-in MCP RBAC telemetry, cardinality caps, privacy, and policy validation."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.mcp_guard import (  # noqa: E402
    GuardConfig,
    evaluate_tool_access,
    load_guard_config,
)
from stigmerig.mcp_server import _record_mcp_rbac_decision, handle_jsonrpc_message  # noqa: E402
from stigmerig.telemetry import TelemetryExporter  # noqa: E402


def _write_rig_policy(root: Path, mcp_policy: dict[str, Any] | None = None) -> Path:
    rig_dir = root / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    if mcp_policy is not None:
        (rig_dir / "rig.json").write_text(
            json.dumps({"mcp": mcp_policy}, indent=2),
            encoding="utf-8",
        )
    return rig_dir


def _init_rig_with_policy(root: Path, mcp_policy: dict[str, Any] | None = None) -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=root / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    if mcp_policy is not None:
        (rig.rig_dir / "rig.json").write_text(
            json.dumps({"mcp": mcp_policy}, indent=2),
            encoding="utf-8",
        )
    return rig


def _rpc_call(
    config: GuardConfig,
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    req_id: int = 1,
) -> dict[str, Any]:
    calls: list[list[str]] = []

    def _runner(argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 0, stdout='{"ok": true}', stderr="")

    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments if arguments is not None else {},
        },
    }
    resp = handle_jsonrpc_message(
        json.dumps(payload),
        config,
        session_id="rbac-telemetry-test",
        runner=_runner,
    )
    assert resp is not None
    return resp


def test_evaluate_tool_access_reason_codes(tmp_path: Path) -> None:
    """evaluate_tool_access returns exact (allowed, reason_code) tuples across all decision branches."""
    root = tmp_path / "repo"
    _write_rig_policy(
        root,
        {
            "allowed_tools": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get"],
            "denied_tools": ["stigmerig_task_get"],
            "roles": {
                "reader": ["stigmerig_guide", "stigmerig_task_get"],
            },
        },
    )
    cfg = load_guard_config(root)

    assert evaluate_tool_access(cfg, "") == (False, "invalid_tool_name")
    assert evaluate_tool_access(cfg, "   ") == (False, "invalid_tool_name")
    assert evaluate_tool_access(cfg, None) == (False, "invalid_tool_name")  # type: ignore[arg-type]
    assert evaluate_tool_access(cfg, "stigmerig_task_get", role="reader") == (False, "denied_tool")
    assert evaluate_tool_access(cfg, "stigmerig_task_create", role="reader") == (False, "not_in_allowed_tools")
    assert evaluate_tool_access(cfg, "stigmerig_guide", role="intruder") == (False, "unknown_role")
    assert evaluate_tool_access(cfg, "stigmerig_task_list", role="reader") == (False, "role_not_permitted")
    assert evaluate_tool_access(cfg, "stigmerig_guide", role="reader") == (True, "allowed")


@pytest.mark.parametrize("mcp_cfg", [None, {"allowed_tools": ["stigmerig_guide"]}, {"audit_rbac": False}])
def test_opt_out_default_creates_no_mcp_rbac_stats_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mcp_cfg: dict[str, Any] | None,
) -> None:
    """When mcp.audit_rbac is false it skips stats; when omitted v0.22 defaults audit_rbac=True."""
    monkeypatch.delenv("STIGMERIG_MCP_ROLE", raising=False)
    root = tmp_path / "repo"
    rig = _init_rig_with_policy(root, mcp_cfg)
    cfg = load_guard_config(root)
    expected_audit = not (isinstance(mcp_cfg, dict) and mcp_cfg.get("audit_rbac") is False)
    assert cfg.audit_rbac is expected_audit
    if expected_audit:
        return

    _rpc_call(cfg, "stigmerig_guide", req_id=1)
    _rpc_call(cfg, "stigmerig_task_create", {"id": "TSK-1", "title": "Blocked"}, req_id=2)

    stats_path = rig.rig_dir / "mcp_rbac_stats.json"
    assert not stats_path.exists()
    metrics = TelemetryExporter(rig).compute_mcp_rbac_metrics()
    assert metrics == {
        "enabled": False,
        "allow": 0,
        "deny": 0,
        "by_tool": {},
        "by_role": {},
        "by_reason": {},
    }


def test_opt_in_records_allow_and_deny_counters_across_reasons(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """mcp.audit_rbac=true records allow/deny counters per tool, role, and reason_code."""
    root = tmp_path / "repo"
    rig = _init_rig_with_policy(
        root,
        {
            "audit_rbac": True,
            "allowed_tools": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get"],
            "denied_tools": ["stigmerig_task_get"],
            "roles": {
                "reader": ["stigmerig_guide"],
                "operator": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_create"],
            },
        },
    )
    cfg = load_guard_config(root)
    assert cfg.audit_rbac is True

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    assert "error" not in _rpc_call(cfg, "stigmerig_guide", req_id=10)
    assert _rpc_call(cfg, "stigmerig_task_get", req_id=11)["error"]["code"] == -32001
    assert _rpc_call(cfg, "stigmerig_task_create", {"id": "T-1", "title": "x"}, req_id=12)["error"]["code"] == -32001
    assert _rpc_call(cfg, "stigmerig_task_list", req_id=13)["error"]["code"] == -32001
    assert _rpc_call(cfg, "stigmerig_guide", {"rig_dir": "../other/.stigmerig"}, req_id=14)["error"]["code"] == -32001

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "intruder")
    assert _rpc_call(cfg, "stigmerig_guide", req_id=15)["error"]["code"] == -32001

    stats = json.loads((rig.rig_dir / "mcp_rbac_stats.json").read_text(encoding="utf-8"))
    assert stats["schema_version"] == 1
    assert stats["allow"] == 1
    assert stats["deny"] == 5
    assert stats["by_reason"] == {
        "allowed": 1,
        "denied_tool": 1,
        "not_in_allowed_tools": 1,
        "role_not_permitted": 1,
        "rig_dir_violation": 1,
        "unknown_role": 1,
    }
    assert stats["by_tool"]["stigmerig_guide"] == {"allow": 1, "deny": 2}
    assert stats["by_tool"]["stigmerig_task_get"] == {"allow": 0, "deny": 1}
    assert stats["by_tool"]["stigmerig_task_create"] == {"allow": 0, "deny": 1}
    assert stats["by_tool"]["stigmerig_task_list"] == {"allow": 0, "deny": 1}
    assert stats["by_role"]["reader"] == {"allow": 1, "deny": 4}
    assert stats["by_role"]["<unknown_role>"] == {"allow": 0, "deny": 1}

    exported = TelemetryExporter(rig).export_metrics_json()["mcp_rbac"]
    assert exported["enabled"] is True
    assert exported["allow"] == 1
    assert exported["deny"] == 5
    assert exported["by_reason"] == stats["by_reason"]


def test_cardinality_cap_unknown_folding_and_over_64_roles(tmp_path: Path) -> None:
    """Unknown tool/role fold into <unknown_tool>/<unknown_role>; >64 configured roles cap into <other>."""
    root = tmp_path / "repo"
    roles = {f"role_{idx:02d}": ["stigmerig_guide"] for idx in range(70)}
    rig_dir = _write_rig_policy(root, {"audit_rbac": True, "roles": roles})
    cfg = load_guard_config(root)

    # Pre-seed 63 configured roles so crossing the 64-key boundary exercises real atomic writes in <200ms.
    seed_roles = {f"role_{idx:02d}": {"allow": 1, "deny": 0} for idx in range(63)}
    (rig_dir / "mcp_rbac_stats.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "allow": 63,
                "deny": 0,
                "by_tool": {"stigmerig_guide": {"allow": 63, "deny": 0}},
                "by_role": seed_roles,
                "by_reason": {"allowed": 63},
            }
        ),
        encoding="utf-8",
    )

    _record_mcp_rbac_decision(cfg, rig_dir, "arbitrary_tool_xyz", "arbitrary_role_xyz", "deny", "unknown_role")
    for idx in range(63, 70):
        _record_mcp_rbac_decision(cfg, rig_dir, "stigmerig_guide", f"role_{idx:02d}", "allow", "allowed")

    stats = json.loads((rig_dir / "mcp_rbac_stats.json").read_text(encoding="utf-8"))
    assert "arbitrary_tool_xyz" not in stats["by_tool"]
    assert "arbitrary_role_xyz" not in stats["by_role"]
    assert stats["by_tool"]["<unknown_tool>"] == {"allow": 0, "deny": 1}
    assert stats["by_role"]["<unknown_role>"] == {"allow": 0, "deny": 1}

    # 64 distinct buckets (role_00..role_62 + <unknown_role>) before role_63..role_69 fold into <other>
    assert len(stats["by_role"]) == 65
    assert "<other>" in stats["by_role"]
    assert stats["by_role"]["<other>"] == {"allow": 7, "deny": 0}
    assert stats["allow"] == 70
    assert stats["deny"] == 1


def test_privacy_invariant_secret_arguments_never_appear_in_stats_or_telemetry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Secret-like strings passed in MCP args or role env never appear in mcp_rbac_stats.json or telemetry JSON."""
    secret = "sk-test-secret-1234567890"
    root = tmp_path / "repo"
    rig = _init_rig_with_policy(
        root,
        {
            "audit_rbac": True,
            "roles": {"operator": ["stigmerig_task_create", "stigmerig_guide"]},
        },
    )
    cfg = load_guard_config(root)

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "operator")
    _rpc_call(cfg, "stigmerig_task_create", {"id": "TSK-99", "title": secret}, req_id=1)
    _rpc_call(cfg, "stigmerig_guide", {"rig_dir": secret}, req_id=2)

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", secret)
    _rpc_call(cfg, "stigmerig_guide", req_id=3)

    raw_stats = (rig.rig_dir / "mcp_rbac_stats.json").read_text(encoding="utf-8")
    assert secret not in raw_stats

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "telemetry", "metrics", "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    assert secret not in out
    parsed = json.loads(out)
    assert parsed["mcp_rbac"]["enabled"] is True
    assert parsed["mcp_rbac"]["allow"] == 1
    assert parsed["mcp_rbac"]["deny"] == 2


def test_sentinel_airgap_skips_writing_mcp_rbac_stats(tmp_path: Path) -> None:
    """Sentinel file in rig_dir or rig_dir.parent suppresses writing mcp_rbac_stats.json."""
    for location in ("in_rig", "in_parent"):
        root = tmp_path / f"repo_{location}"
        rig_dir = _write_rig_policy(root, {"audit_rbac": True})
        cfg = load_guard_config(root)
        sentinel_parent = rig_dir if location == "in_rig" else rig_dir.parent
        (sentinel_parent / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")

        _record_mcp_rbac_decision(cfg, rig_dir, "stigmerig_guide", None, "allow", "allowed")
        assert not (rig_dir / "mcp_rbac_stats.json").exists()


def test_telemetry_mcp_rbac_zeroed_on_missing_corrupt_or_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """TelemetryExporter returns zeroed mcp_rbac structure for missing, corrupt, or symlinked stats."""
    root = tmp_path / "repo"
    rig = _init_rig_with_policy(root, {"audit_rbac": True})
    exporter = TelemetryExporter(rig)
    expected_zero = {
        "enabled": True,
        "allow": 0,
        "deny": 0,
        "by_tool": {},
        "by_role": {},
        "by_reason": {},
    }

    # 1. Missing file
    assert exporter.compute_mcp_rbac_metrics() == expected_zero
    assert exporter.export_metrics_json()["mcp_rbac"] == expected_zero

    # 2. Corrupt JSON and wrong schema_version
    stats_path = rig.rig_dir / "mcp_rbac_stats.json"
    for bad_content in ("{not valid json", "[]", '{"schema_version": 99, "allow": 5}'):
        stats_path.write_text(bad_content, encoding="utf-8")
        assert exporter.compute_mcp_rbac_metrics() == expected_zero
        assert exporter.export_metrics_json()["mcp_rbac"] == expected_zero

    # 3. Symlinked stats file (mocked so test works regardless of OS symlink privileges)
    stats_path.write_text(json.dumps({"schema_version": 1, "allow": 42, "deny": 3}), encoding="utf-8")
    orig_is_symlink = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda p: True if p == stats_path else orig_is_symlink(p))
    assert exporter.compute_mcp_rbac_metrics() == expected_zero
    assert exporter.export_metrics_json()["mcp_rbac"] == expected_zero


def test_policy_check_json_accepts_bool_audit_rbac_and_rejects_non_bool(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """policy check --json accepts boolean mcp.audit_rbac and exits 1 on non-boolean values."""
    for val in (True, False):
        root = tmp_path / f"ok_{val}"
        rig_dir = _write_rig_policy(root, {"audit_rbac": val})
        rc = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--json"])
        assert rc == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True
        assert payload["exit_code"] == 0

    for idx, bad_val in enumerate(("true", 1, 0, None, [], {})):
        root = tmp_path / f"bad_{idx}"
        rig_dir = _write_rig_policy(root, {"audit_rbac": bad_val})
        rc = cli.main(["--rig-dir", str(rig_dir), "policy", "check", "--json"])
        assert rc == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert payload["exit_code"] == 1
        assert any(
            issue["code"] == "invalid_mcp" and issue["field"] == "mcp.audit_rbac"
            for issue in payload["issues"]
        )
