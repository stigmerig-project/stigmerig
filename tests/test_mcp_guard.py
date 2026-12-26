"""Unit tests for StigmeRig MCP airgap and path-confinement guardrails."""

from __future__ import annotations

import dataclasses
import json
import os
import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.mcp_guard import (  # noqa: E402
    DEFAULT_SENTINEL_FILES,
    AirgapViolation,
    GuardConfig,
    load_guard_config,
    resolve_safe_repo_path,
    resolve_safe_rig_dir,
)


def _write_rig_json(root: Path, payload: dict) -> None:
    rig_dir = root / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "rig.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _norm(path: Path) -> str:
    return os.path.normcase(str(path.resolve(strict=False)))


def test_constants_and_guard_config_dataclass(tmp_path: Path) -> None:
    """Guard constants, exception hierarchy, and frozen dataclass match contract."""
    assert DEFAULT_SENTINEL_FILES == ("DO_NOT_READ_UNLESS_REQUESTED.md",)
    assert issubclass(AirgapViolation, ValueError)
    assert dataclasses.is_dataclass(GuardConfig)

    cfg = GuardConfig(
        root=tmp_path.resolve(),
        allowed_rigs=frozenset({_norm(tmp_path / ".stigmerig")}),
        blocked_dirs=frozenset({"restricted"}),
        sentinel_files=DEFAULT_SENTINEL_FILES,
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        cfg.root = tmp_path / "other"  # type: ignore[misc]


def test_load_guard_config_defaults_and_rig_json_overrides(tmp_path: Path) -> None:
    """load_guard_config resolves root, reads optional mcp config, and normalizes allow_rigs."""
    root = tmp_path / "workspace"
    root.mkdir()

    default_cfg = load_guard_config(str(root))
    assert default_cfg.root == root.resolve()
    assert _norm(root / ".stigmerig") in default_cfg.allowed_rigs
    assert default_cfg.sentinel_files == DEFAULT_SENTINEL_FILES
    assert isinstance(default_cfg.blocked_dirs, frozenset)

    _write_rig_json(
        root,
        {
            "mcp": {
                "blocked_dirs": ["Restricted", "PrivateVault"],
                "sentinel_files": ["DO_NOT_READ_UNLESS_REQUESTED.md", "AIRGAP_STOP.md"],
            }
        },
    )
    (root / "sub").mkdir()
    cfg = load_guard_config(root / "sub" / "..", allow_rigs=["sub/.stigmerig"])
    assert cfg.root == root.resolve()
    assert _norm(root / ".stigmerig") in cfg.allowed_rigs
    assert _norm(root / "sub" / ".stigmerig") in cfg.allowed_rigs
    assert {d.casefold() for d in cfg.blocked_dirs} >= {"restricted", "privatevault"}
    assert cfg.sentinel_files == ("DO_NOT_READ_UNLESS_REQUESTED.md", "AIRGAP_STOP.md")


@pytest.mark.parametrize(
    "bad_allow_rig",
    [
        "../outside/.stigmerig",
        "sub/../../outside/.stigmerig",
        "/workspace/other/.stigmerig",
        "C:\\outside\\.stigmerig",
        "\\\\server\\share\\.stigmerig",
        "Restricted/.stigmerig",
        "restricted/nested/.stigmerig",
    ],
)
def test_load_guard_config_rejects_unsafe_allow_rigs(tmp_path: Path, bad_allow_rig: str) -> None:
    """load_guard_config rejects allow_rigs that escape root or enter blocked_dirs."""
    root = tmp_path / "repo"
    _write_rig_json(root, {"mcp": {"blocked_dirs": ["Restricted"]}})

    with pytest.raises(AirgapViolation):
        load_guard_config(root, allow_rigs=[bad_allow_rig])


def test_load_guard_config_rejects_allow_rig_with_sentinel_ancestor(tmp_path: Path) -> None:
    """load_guard_config rejects allow_rigs guarded by an ancestor sentinel file."""
    root = tmp_path / "repo"
    (root / "secret" / "nested").mkdir(parents=True)
    (root / "secret" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("stop", encoding="utf-8")

    with pytest.raises(AirgapViolation):
        load_guard_config(root, allow_rigs=["secret/nested/.stigmerig"])


def test_resolve_safe_rig_dir_allows_default_and_allowlisted_rigs(tmp_path: Path) -> None:
    """resolve_safe_rig_dir permits root .stigmerig and explicitly allowlisted sub-rigs."""
    root = tmp_path / "repo"
    (root / ".stigmerig").mkdir(parents=True)
    (root / "sub" / ".stigmerig").mkdir(parents=True)

    cfg = load_guard_config(root, allow_rigs=["sub/.stigmerig"])

    assert resolve_safe_rig_dir(cfg) == (root / ".stigmerig").resolve(strict=False)
    assert resolve_safe_rig_dir(cfg, ".stigmerig") == (root / ".stigmerig").resolve(strict=False)
    assert resolve_safe_rig_dir(cfg, "sub/.stigmerig") == (root / "sub" / ".stigmerig").resolve(strict=False)


def test_resolve_safe_rig_dir_rejects_non_allowlisted_rig(tmp_path: Path) -> None:
    """resolve_safe_rig_dir rejects valid sub-rigs not explicitly passed via allow_rigs."""
    root = tmp_path / "repo"
    (root / ".stigmerig").mkdir(parents=True)
    (root / "sub" / ".stigmerig").mkdir(parents=True)

    cfg = load_guard_config(root)

    with pytest.raises(AirgapViolation):
        resolve_safe_rig_dir(cfg, "sub/.stigmerig")


@pytest.mark.parametrize(
    "bad_rig",
    [
        "",
        "   ",
        "/workspace/.stigmerig",
        "C:\\other\\.stigmerig",
        "\\\\server\\share\\.stigmerig",
        "../outside/.stigmerig",
        "sub/../../outside/.stigmerig",
        "restricted/.stigmerig",
        "RESTRICTED/nested/.stigmerig",
    ],
)
def test_resolve_safe_rig_dir_rejects_traversal_absolute_and_blocked_dirs(
    tmp_path: Path,
    bad_rig: str,
) -> None:
    """resolve_safe_rig_dir rejects absolute paths, escapes, and case-folded blocked dirs."""
    root = tmp_path / "repo"
    _write_rig_json(root, {"mcp": {"blocked_dirs": ["Restricted"]}})
    cfg = load_guard_config(root)

    with pytest.raises(AirgapViolation):
        resolve_safe_rig_dir(cfg, bad_rig)


def test_resolve_safe_rig_dir_rejects_ancestor_sentinel(tmp_path: Path) -> None:
    """resolve_safe_rig_dir rejects rigs when an ancestor or target has a sentinel file."""
    root = tmp_path / "repo"
    _write_rig_json(root, {"mcp": {"sentinel_files": ["DO_NOT_READ_UNLESS_REQUESTED.md", "CUSTOM_LOCK.md"]}})
    (root / "vault" / "team" / ".stigmerig").mkdir(parents=True)
    cfg = load_guard_config(root, allow_rigs=["vault/team/.stigmerig"])

    (root / "vault" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("locked", encoding="utf-8")
    with pytest.raises(AirgapViolation):
        resolve_safe_rig_dir(cfg, "vault/team/.stigmerig")

    (root / "vault" / "DO_NOT_READ_UNLESS_REQUESTED.md").unlink()
    (root / "vault" / "team" / "CUSTOM_LOCK.md").write_text("locked", encoding="utf-8")
    with pytest.raises(AirgapViolation):
        resolve_safe_rig_dir(cfg, "vault/team/.stigmerig")


def test_resolve_safe_rig_dir_rejects_symlink_escape_real_and_mocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """resolve_safe_rig_dir blocks symlink escapes both via mocked resolve and real symlink."""
    root = tmp_path / "repo"
    outside = tmp_path / "outside"
    (root / ".stigmerig").mkdir(parents=True)
    (outside / ".stigmerig").mkdir(parents=True)

    cfg = load_guard_config(root, allow_rigs=["escape_rig"])

    # Deterministic mocked symlink resolution escape (works without Windows symlink privilege)
    orig_resolve = Path.resolve

    def _fake_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "escape_rig":
            return (outside / ".stigmerig").resolve(strict=False)
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", _fake_resolve)
    with pytest.raises(AirgapViolation):
        resolve_safe_rig_dir(cfg, "escape_rig")
    monkeypatch.undo()

    # Real filesystem symlink check when OS permits symlink creation
    link_path = root / "real_link"
    try:
        os.symlink(outside / ".stigmerig", link_path, target_is_directory=True)
    except OSError:
        pytest.skip("OS lacks symlink creation privileges")

    cfg_with_link = load_guard_config(root)
    with pytest.raises(AirgapViolation):
        resolve_safe_rig_dir(cfg_with_link, "real_link")


def test_resolve_safe_repo_path_valid_relative_and_base_dir(tmp_path: Path) -> None:
    """resolve_safe_repo_path resolves valid relative paths under root or base_dir."""
    root = tmp_path / "repo"
    (root / "docs" / "plans").mkdir(parents=True)
    cfg = load_guard_config(root)

    p1 = resolve_safe_repo_path(cfg, "docs/plans/phase1.md")
    assert p1 == (root / "docs" / "plans" / "phase1.md").resolve(strict=False)

    p2 = resolve_safe_repo_path(cfg, "plans/phase1.md", base_dir=root / "docs")
    assert p2 == (root / "docs" / "plans" / "phase1.md").resolve(strict=False)


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "/workspace/file.txt",
        "C:\\Windows\\win.ini",
        "\\\\server\\share\\secret.txt",
        "../outside.txt",
        "docs/../../outside.txt",
        "restricted/secret.txt",
        "sub/RESTRICTED/secret.txt",
    ],
)
def test_resolve_safe_repo_path_rejects_empty_absolute_escape_and_blocked(
    tmp_path: Path,
    bad_path: str,
) -> None:
    """resolve_safe_repo_path rejects empty, absolute, traversal, and blocked paths."""
    root = tmp_path / "repo"
    _write_rig_json(root, {"mcp": {"blocked_dirs": ["Restricted"]}})
    cfg = load_guard_config(root)

    with pytest.raises(AirgapViolation):
        resolve_safe_repo_path(cfg, bad_path)


def test_resolve_safe_repo_path_rejects_ancestor_sentinel(tmp_path: Path) -> None:
    """resolve_safe_repo_path walks ancestors and rejects paths under sentinel files."""
    root = tmp_path / "repo"
    _write_rig_json(root, {"mcp": {"sentinel_files": ["DO_NOT_READ_UNLESS_REQUESTED.md", "STOP.md"]}})
    (root / "private" / "sub").mkdir(parents=True)
    (root / "private" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("do not read", encoding="utf-8")
    cfg = load_guard_config(root)

    with pytest.raises(AirgapViolation):
        resolve_safe_repo_path(cfg, "private/sub/notes.md")

    (root / "private" / "DO_NOT_READ_UNLESS_REQUESTED.md").unlink()
    (root / "private" / "sub" / "STOP.md").write_text("stop", encoding="utf-8")
    with pytest.raises(AirgapViolation):
        resolve_safe_repo_path(cfg, "private/sub/notes.md")


def test_resolve_safe_repo_path_rejects_symlink_escape_real_and_mocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """resolve_safe_repo_path rejects symlink escapes via mocked resolve and real symlink."""
    root = tmp_path / "repo"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("secret", encoding="utf-8")

    cfg = load_guard_config(root)

    orig_resolve = Path.resolve

    def _fake_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "escape.txt":
            return (outside / "secret.txt").resolve(strict=False)
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", _fake_resolve)
    with pytest.raises(AirgapViolation):
        resolve_safe_repo_path(cfg, "escape.txt")
    monkeypatch.undo()

    link_dir = root / "link_out"
    try:
        os.symlink(outside, link_dir, target_is_directory=True)
    except OSError:
        pytest.skip("OS lacks symlink creation privileges")

    with pytest.raises(AirgapViolation):
        resolve_safe_repo_path(cfg, "link_out/secret.txt")


@pytest.mark.parametrize(
    "raw_content",
    [
        "{invalid json",
        '["not", "an", "object"]',
        json.dumps({"mcp": ["not", "a", "dict"]}),
        json.dumps({"mcp": "invalid-str"}),
        json.dumps({"mcp": {"blocked_dirs": "Restricted"}}),
        json.dumps({"mcp": {"blocked_dirs": {"dir": "Restricted"}}}),
        json.dumps({"mcp": {"blocked_dirs": [123]}}),
        json.dumps({"mcp": {"sentinel_files": "SENTINEL.md"}}),
        json.dumps({"mcp": {"sentinel_files": {"file": "SENTINEL.md"}}}),
        json.dumps({"mcp": {"sentinel_files": [None]}}),
    ],
)
def test_v030_s2_02_load_guard_config_fails_closed_on_malformed_rig_json(
    tmp_path: Path,
    raw_content: str,
) -> None:
    """V030-S2-02: invalid JSON or wrong mcp/blocked_dirs/sentinel_files types raise AirgapViolation."""
    root = tmp_path / "repo"
    rig_dir = root / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "rig.json").write_text(raw_content, encoding="utf-8")

    with pytest.raises(AirgapViolation):
        load_guard_config(root)


def test_v030_s2_02_custom_sentinel_files_always_union_defaults(tmp_path: Path) -> None:
    """V030-S2-02: custom sentinel_files in rig.json always retain DEFAULT_SENTINEL_FILES."""
    root = tmp_path / "repo"
    _write_rig_json(root, {"mcp": {"sentinel_files": ["CUSTOM_STOP.md"]}})
    cfg = load_guard_config(root)
    assert cfg.sentinel_files == ("DO_NOT_READ_UNLESS_REQUESTED.md", "CUSTOM_STOP.md")

    (root / "secret" / "sub").mkdir(parents=True)
    (root / "secret" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("stop", encoding="utf-8")
    with pytest.raises(AirgapViolation):
        resolve_safe_repo_path(cfg, "secret/sub/note.txt")

    _write_rig_json(root, {"mcp": {"sentinel_files": []}})
    cfg_empty = load_guard_config(root)
    assert cfg_empty.sentinel_files == DEFAULT_SENTINEL_FILES


def _rpc_msg(method: str, req_id: int = 1, params: dict | None = None) -> str:
    payload: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    return json.dumps(payload)


def test_tools_list_unconfigured_returns_all_36(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """v0.22 Decision 2 Option 1: unconfigured policy defaults to fail-closed readonly (5 tools)."""
    from stigmerig.mcp_server import handle_jsonrpc_message

    root = tmp_path / "repo"
    (root / ".stigmerig").mkdir(parents=True)
    monkeypatch.delenv("STIGMERIG_MCP_ROLE", raising=False)
    resp = handle_jsonrpc_message(_rpc_msg("tools/list"), load_guard_config(root), session_id="mcp-open")
    assert resp is not None and len(resp["result"]["tools"]) == 5


def test_tools_list_filtered_by_role_allow_and_deny(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """tools/list filters by STIGMERIG_MCP_ROLE, allowed_tools, and denied_tools."""
    from stigmerig.mcp_server import handle_jsonrpc_message

    root = tmp_path / "repo"
    _write_rig_json(
        root,
        {
            "mcp": {
                "allowed_tools": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_doctor"],
                "denied_tools": ["stigmerig_doctor"],
                "roles": {
                    "readonly": ["stigmerig_guide", "stigmerig_doctor"],
                    "builder": ["stigmerig_guide", "stigmerig_task_list"],
                },
            }
        },
    )
    cfg = load_guard_config(root)
    monkeypatch.delenv("STIGMERIG_MCP_ROLE", raising=False)
    assert handle_jsonrpc_message(_rpc_msg("tools/list", 1), cfg, session_id="m1")["result"]["tools"] == []
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "ghost")
    assert handle_jsonrpc_message(_rpc_msg("tools/list", 2), cfg, session_id="m2")["result"]["tools"] == []
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "readonly")
    ro = handle_jsonrpc_message(_rpc_msg("tools/list", 3), cfg, session_id="m3")
    assert [t["name"] for t in ro["result"]["tools"]] == ["stigmerig_guide"]


def test_compact_surface_tools_list_filters_by_role(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """surface='compact' exposes 4 routers unfiltered and trims routers/actions by role."""
    from stigmerig import mcp_server

    open_root = tmp_path / "open_repo"
    (open_root / ".stigmerig").mkdir(parents=True)
    monkeypatch.delenv("STIGMERIG_MCP_ROLE", raising=False)
    from stigmerig.capabilities import build_canonical_role_presets
    import dataclasses
    open_cfg = dataclasses.replace(load_guard_config(open_root), allowed_tools=build_canonical_role_presets()["admin"])
    open_list = mcp_server.handle_jsonrpc_message(
        _rpc_msg("tools/list", 1), open_cfg, session_id="mc-open", surface="compact"
    )
    assert {t["name"] for t in open_list["result"]["tools"]} == {
        "stigmerig_discover", "stigmerig_task", "stigmerig_gate", "stigmerig_oversight",
    }

    root = tmp_path / "repo"
    _write_rig_json(root, {"mcp": {"roles": {"readonly": ["stigmerig_guide", "stigmerig_task_list"]}}})
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "readonly")
    resp = mcp_server.handle_jsonrpc_message(
        _rpc_msg("tools/list", 2), load_guard_config(root), session_id="mc-ro", surface="compact"
    )
    by_name = {t["name"]: t for t in resp["result"]["tools"]}
    assert set(by_name.keys()) == {"stigmerig_discover", "stigmerig_task"}
    assert by_name["stigmerig_discover"]["inputSchema"]["properties"]["action"]["enum"] == ["guide"]
    assert by_name["stigmerig_task"]["inputSchema"]["properties"]["action"]["enum"] == ["task_list"]


def test_compact_surface_dispatch_rbac_and_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Compact surface dispatches permitted actions, denies unauthorized, and rejects invalid names."""
    import io
    import subprocess
    from stigmerig import mcp_server

    root = tmp_path / "repo"
    _write_rig_json(root, {"mcp": {"roles": {"readonly": ["stigmerig_guide", "stigmerig_task_list"]}}})
    cfg = load_guard_config(root)
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "readonly")
    called: list[list[str]] = []

    def _fake_runner(argv, **kwargs):
        called.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, stdout='{"ok":true}', stderr="")

    ok = mcp_server.handle_jsonrpc_message(
        _rpc_msg("tools/call", 1, {"name": "stigmerig_discover", "arguments": {"action": "guide", "args": {"tier": "L1"}}}),
        cfg, session_id="mc-1", runner=_fake_runner, surface="compact",
    )
    assert "result" in ok and called and "guide" in called[0]

    deny = mcp_server.handle_jsonrpc_message(
        _rpc_msg("tools/call", 2, {"name": "stigmerig_task", "arguments": {"action": "task_claim", "args": {"id": "TSK-1", "agent": "b1"}}}),
        cfg, session_id="mc-2", runner=_fake_runner, surface="compact",
    )
    raw = mcp_server.handle_jsonrpc_message(
        _rpc_msg("tools/call", 3, {"name": "stigmerig_guide", "arguments": {}}),
        cfg, session_id="mc-3", runner=_fake_runner, surface="compact",
    )
    unk = mcp_server.handle_jsonrpc_message(
        _rpc_msg("tools/call", 4, {"name": "stigmerig_discover", "arguments": {"action": "bogus"}}),
        cfg, session_id="mc-4", runner=_fake_runner, surface="compact",
    )
    assert deny["error"]["code"] == -32001 and raw["error"]["code"] == -32602 and unk["error"]["code"] == -32602

    monkeypatch.setattr(sys, "stdin", io.StringIO(""))
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    assert mcp_server.main(["--root", str(root), "--surface", "compact"]) == 0


def test_rbac_deny_logs_worm_audit_row_and_payload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """RBAC deny writes WORM audit_log row with UUID4 denial_id and updates stats cache atomically."""
    import sqlite3
    import uuid
    from stigmerig.db import StigmeRigDB
    from stigmerig.mcp_server import handle_jsonrpc_message

    root = tmp_path / "audit_repo"
    rig_dir = root / ".stigmerig"
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    _write_rig_json(root, {"mcp": {"audit_rbac": True, "roles": {"readonly": ["stigmerig_guide"]}}})
    cfg = load_guard_config(root)
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "readonly")

    captured: list[str] = []
    orig_log = StigmeRigDB.log_audit
    monkeypatch.setattr(
        StigmeRigDB,
        "log_audit",
        lambda self, task_id, action, agent, verification_status, payload="": (
            captured.append(payload) if action == "mcp_rbac_deny" else None,
            orig_log(self, task_id, action, agent, verification_status, payload),
        )[1],
    )
    resp = handle_jsonrpc_message(
        _rpc_msg("tools/call", 1, {"name": "stigmerig_task_claim", "arguments": {"id": "TSK-1", "agent": "b1"}}),
        cfg, session_id="mcp-audit-deny",
    )
    assert resp is not None and resp["error"]["code"] == -32001
    conn = sqlite3.connect(str(rig_dir / "audit.db"))
    rows = conn.execute("SELECT task_id, action, verification_status FROM audit_log WHERE action = 'mcp_rbac_deny'").fetchall()
    conn.close()
    assert rows == [("MCP-RBAC", "mcp_rbac_deny", "denied")] and db.verify_audit_chain()[0] is True
    assert json.loads((rig_dir / "mcp_rbac_stats.json").read_text(encoding="utf-8"))["deny"] == 1
    parsed = json.loads(captured[0])
    assert set(parsed.keys()) == {"denial_id", "tool", "role", "reason"} and uuid.UUID(parsed["denial_id"]).version == 4
    assert parsed["tool"] == "stigmerig_task_claim" and parsed["role"] == "readonly"


def test_rbac_deny_skips_uninitialized_and_sentinel_rigs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """RBAC deny skips WORM audit write when rig is uninitialized or sentinel-protected."""
    import sqlite3
    from stigmerig.db import StigmeRigDB
    from stigmerig.mcp_server import handle_jsonrpc_message

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "readonly")
    call_msg = _rpc_msg("tools/call", 1, {"name": "stigmerig_task_claim", "arguments": {"id": "TSK-1", "agent": "b1"}})

    uninit_root = tmp_path / "uninit_repo"
    _write_rig_json(uninit_root, {"mcp": {"audit_rbac": True, "roles": {"readonly": ["stigmerig_guide"]}}})
    r_uninit = handle_jsonrpc_message(call_msg, load_guard_config(uninit_root), session_id="mc-u")
    assert r_uninit["error"]["code"] == -32001 and not (uninit_root / ".stigmerig" / "audit.db").exists()

    sent_root = tmp_path / "sent_repo"
    sent_rig = sent_root / ".stigmerig"
    StigmeRigDB(rig_dir=sent_rig).init_rig(scaffold_icm=False)
    _write_rig_json(sent_root, {"mcp": {"audit_rbac": True, "roles": {"readonly": ["stigmerig_guide"]}}})
    (sent_root / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("stop", encoding="utf-8")
    r_sent = handle_jsonrpc_message(call_msg, load_guard_config(sent_root), session_id="mc-s")
    assert r_sent["error"]["code"] == -32001 and not (sent_rig / "mcp_rbac_stats.json").exists()
    conn = sqlite3.connect(str(sent_rig / "audit.db"))
    count = conn.execute("SELECT COUNT(*) FROM audit_log WHERE action = 'mcp_rbac_deny'").fetchone()[0]
    conn.close()
    assert count == 0


def test_cli_surface_forwards_to_run_mcp_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """cli.main(['mcp', '--surface', 'compact']) forwards surface='compact' and rejects invalid values."""
    from stigmerig import cli, mcp_server

    captured: list[str] = []
    monkeypatch.setattr(
        mcp_server,
        "run_mcp_command",
        lambda args: (captured.append(str(getattr(args, "surface", None))), 0)[1],
    )
    assert cli.main(["mcp", "--root", str(tmp_path), "--surface", "compact"]) == 0
    assert captured == ["compact"]
    assert cli.main(["mcp", "--root", str(tmp_path)]) == 0
    assert captured == ["compact", "full"]
    with pytest.raises(SystemExit) as exc:
        cli.main(["mcp", "--root", str(tmp_path), "--surface", "bogus"])
    assert exc.value.code == 2
