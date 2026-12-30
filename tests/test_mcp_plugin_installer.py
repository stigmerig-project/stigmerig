"""Hermetic tests for opt-in Antigravity MCP companion plugin installer."""

from __future__ import annotations

import json
import os
from pathlib import Path
import pytest

from stigmerig import __version__, mcp_plugin


def test_mcp_plugin_preview_apply_check_uninstall(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    plugins_root = tmp_path / "plugins"
    plugins_root.mkdir()

    prev = mcp_plugin.sync_mcp_plugin(repo, ["antigravity"], action="preview", plugins_root=plugins_root)
    assert len(prev) == 1
    assert prev[0]["action"] == "would_install_mcp_plugin"
    assert prev[0]["status"] == "missing"
    assert not (plugins_root / "stigmerig").exists()

    applied = mcp_plugin.sync_mcp_plugin(repo, ["antigravity"], action="apply", plugins_root=plugins_root)
    assert applied[0]["action"] == "installed_mcp_plugin"
    pdir = plugins_root / "stigmerig"
    manifest = json.loads((pdir / "plugin.json").read_text(encoding="utf-8"))
    cfg = json.loads((pdir / "mcp_config.json").read_text(encoding="utf-8"))
    assert manifest["name"] == "stigmerig"
    assert manifest["version"] == __version__
    assert cfg["mcpServers"]["stigmerig"]["args"][:4] == ["-m", "stigmerig", "mcp", "--root"]
    assert Path(cfg["mcpServers"]["stigmerig"]["args"][4]) == repo.resolve()
    assert cfg["mcpServers"]["stigmerig"]["env"] == {"PYTHONUTF8": "1"}
    assert (pdir / "assets" / "logo.svg").is_file()

    chk = mcp_plugin.sync_mcp_plugin(repo, ["antigravity"], action="check", plugins_root=plugins_root)
    assert chk[0]["status"] == "ok"

    uprev = mcp_plugin.sync_mcp_plugin(repo, ["antigravity"], action="uninstall_preview", plugins_root=plugins_root)
    assert uprev[0]["action"] == "would_remove_mcp_plugin"
    assert pdir.exists()

    uapp = mcp_plugin.sync_mcp_plugin(repo, ["antigravity"], action="uninstall_apply", plugins_root=plugins_root)
    assert uapp[0]["action"] == "removed_mcp_plugin"
    assert not pdir.exists()

    uabs = mcp_plugin.sync_mcp_plugin(repo, ["antigravity"], action="uninstall_apply", plugins_root=plugins_root)
    assert uabs[0]["status"] == "absent"


def test_mcp_plugin_skips_non_antigravity_and_guards_sentinel(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    plugins_root = tmp_path / "plugins"
    plugins_root.mkdir()

    assert mcp_plugin.sync_mcp_plugin(repo, ["claude"], action="apply", plugins_root=plugins_root) == []

    (repo / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("private", encoding="utf-8")
    with pytest.raises(ValueError, match="sentinel"):
        mcp_plugin.sync_mcp_plugin(repo, ["antigravity"], action="preview", plugins_root=plugins_root)
    with pytest.raises(ValueError, match="sentinel"):
        mcp_plugin.sync_mcp_plugin(repo, ["antigravity"], action="apply", plugins_root=plugins_root)


def test_mcp_plugin_rejects_symlink_target(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    plugins_root = tmp_path / "plugins"
    plugins_root.mkdir()
    target = plugins_root / "stigmerig"

    monkeypatch.setattr(mcp_plugin, "_is_link", lambda p: Path(p) == target)
    with pytest.raises(ValueError, match="symlink or junction"):
        mcp_plugin.sync_mcp_plugin(repo, ["antigravity"], action="apply", plugins_root=plugins_root)


def test_mcp_plugin_rbac_role_validation_and_warnings(tmp_path: Path) -> None:
    repo = tmp_path / "rbac_repo"
    rig_dir = repo / ".stigmerig"
    rig_dir.mkdir(parents=True)
    rig_path = rig_dir / "rig.json"
    rig_payload = {
        "mcp": {
            "roles": {
                "readonly": ["stigmerig_task_list"],
                "operator": list(mcp_plugin.COMPANION_REQUIRED_TOOLS) + ["stigmerig_task_list"],
            }
        }
    }
    raw_before = json.dumps(rig_payload, indent=2)
    rig_path.write_text(raw_before, encoding="utf-8")
    plugins_root = tmp_path / "plugins"
    plugins_root.mkdir()

    # Omitted --mcp-role warns with Fix hint and never mutates rig.json
    omitted = mcp_plugin.sync_mcp_plugin(repo, ["antigravity"], action="preview", plugins_root=plugins_root)
    assert "warning" in omitted[0] and "fail-closed" in omitted[0]["warning"]
    assert "--mcp-role" in omitted[0]["fix"]
    assert rig_path.read_text(encoding="utf-8") == raw_before

    # Unknown --mcp-role fails closed
    with pytest.raises(ValueError, match="Unknown --mcp-role"):
        mcp_plugin.sync_mcp_plugin(repo, ["antigravity"], action="apply", plugins_root=plugins_root, mcp_role="admin")

    # Role missing companion tools warns listing missing tools
    partial = mcp_plugin.sync_mcp_plugin(repo, ["antigravity"], action="apply", plugins_root=plugins_root, mcp_role="readonly")
    assert "open_stigmerig_companion" in partial[0]["warning"]
    cfg = json.loads((plugins_root / "stigmerig" / "mcp_config.json").read_text(encoding="utf-8"))
    assert cfg["mcpServers"]["stigmerig"]["env"]["STIGMERIG_MCP_ROLE"] == "readonly"

    # Complete operator role writes env and emits zero warning
    ok_res = mcp_plugin.sync_mcp_plugin(repo, ["antigravity"], action="apply", plugins_root=plugins_root, mcp_role="operator")
    assert "warning" not in ok_res[0]
    cfg2 = json.loads((plugins_root / "stigmerig" / "mcp_config.json").read_text(encoding="utf-8"))
    assert cfg2["mcpServers"]["stigmerig"]["env"]["STIGMERIG_MCP_ROLE"] == "operator"
    assert rig_path.read_text(encoding="utf-8") == raw_before


def test_policy_check_accepts_companion_tools_and_migrate_includes_operator(tmp_path: Path) -> None:
    from stigmerig.db import StigmeRigDB
    from stigmerig import policy

    rig_dir = tmp_path / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False)
    mig = policy.migrate_rig_rbac(rig_dir, target_profile="team", apply=True)
    assert mig["ok"] is True
    roles = json.loads((rig_dir / "rig.json").read_text(encoding="utf-8"))["mcp"]["roles"]
    assert "operator" in roles
    assert "stigmerig_resources_read" in mcp_plugin.COMPANION_REQUIRED_TOOLS
    for tool in mcp_plugin.COMPANION_REQUIRED_TOOLS:
        assert tool in roles["operator"]

    chk = policy.validate_rig_policy(rig_dir)
    unknown = [i for i in chk.get("issues", []) if i.get("code") == "unknown_mcp_tool"]
    assert unknown == []


def test_operator_role_reads_companion_resource_via_jsonrpc(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from stigmerig.db import StigmeRigDB
    from stigmerig import policy
    from stigmerig.mcp_guard import load_guard_config
    from stigmerig.mcp_server import handle_jsonrpc_message

    rig_dir = tmp_path / ".stigmerig"
    StigmeRigDB(rig_dir=rig_dir).init_rig(scaffold_icm=False)
    mig = policy.migrate_rig_rbac(rig_dir, target_profile="team", apply=True)
    assert mig["ok"] is True

    cfg = load_guard_config(tmp_path)
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "operator")
    resp = handle_jsonrpc_message(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 42,
                "method": "resources/read",
                "params": {"uri": "ui://stigmerig/companion.html"},
            }
        ),
        cfg,
        session_id="companion-op",
    )
    assert resp is not None and "result" in resp
    contents = resp["result"]["contents"]
    assert len(contents) == 1
    assert contents[0]["uri"] == "ui://stigmerig/companion.html"
    assert contents[0]["text"]

