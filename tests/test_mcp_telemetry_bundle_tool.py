"""Hermetic unit tests for MCP tool `stigmerig_telemetry_bundle`."""

from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.capabilities import CORE_CAPABILITIES  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.mcp_guard import GuardConfig, load_guard_config  # noqa: E402
from stigmerig.mcp_server import _INPROCESS_TOOLS, handle_jsonrpc_message  # noqa: E402
from stigmerig.mcp_tools import FORBIDDEN_FLAGS, _build_tool_spec, build_argv, list_tool_definitions  # noqa: E402
from stigmerig.policy import validate_rig_policy  # noqa: E402

TOOL_NAME = "stigmerig_telemetry_bundle"
_FORBIDDEN_BUNDLE_KEYS = frozenset(
    {"payload", "payload_hash", "rig_dir", "rig_id", "fix", "msg", "message", "next_action", "next_tier_diff"}
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _init_enterprise_rig(root: Path, overrides: dict[str, Any] | None = None) -> tuple[Path, StigmeRigDB]:
    rig_dir = root / ".stigmerig"
    with redirect_stdout(io.StringIO()):
        rc = cli.main(["--rig-dir", str(rig_dir), "init", "--profile", "enterprise"])
    assert rc == 0
    if overrides:
        cfg_path = rig_dir / "rig.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg.update(overrides)
        cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return rig_dir, StigmeRigDB(rig_dir=rig_dir)


def _rpc(
    config: GuardConfig,
    arguments: dict[str, Any] | None = None,
    *,
    req_id: int = 1,
    runner: Any = None,
    tool_name: str = TOOL_NAME,
) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments if arguments is not None else {}},
    }
    import dataclasses as _dc
    from stigmerig.capabilities import build_canonical_role_presets as _bcrp
    if not config.role_tool_allowlists and config.allowed_tools is None:
        config = _dc.replace(config, allowed_tools=_bcrp()['admin'], audit_rbac=False)
    resp = handle_jsonrpc_message(
        json.dumps(payload),
        config,
        session_id="mcp-telemetry-bundle-test",
        runner=runner,
    )
    assert resp is not None
    assert resp.get("jsonrpc") == "2.0"
    assert resp.get("id") == req_id
    return resp


def _parse_inproc_json(resp: dict[str, Any], *, expect_error: bool) -> tuple[str, dict[str, Any]]:
    assert "error" not in resp
    result = resp["result"]
    assert result["isError"] is expect_error
    raw_text = result["content"][0]["text"]
    body = raw_text.split("\n", 1)[1] if expect_error and raw_text.startswith("Exit code ") else raw_text
    return raw_text, json.loads(body)


def _snapshot_tree(root: Path) -> dict[str, tuple[int, str]]:
    snap: dict[str, tuple[int, str]] = {}
    for item in sorted(root.rglob("*")):
        if item.is_file():
            raw = item.read_bytes()
            snap[item.relative_to(root).as_posix()] = (len(raw), hashlib.sha256(raw).hexdigest())
    return snap


def _collect_keys(obj: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(str(k))
            keys.update(_collect_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            keys.update(_collect_keys(item))
    return keys


def _write_json(path: Path, data: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def test_contract_schema_parity_and_build_argv(tmp_path: Path) -> None:
    """Catalog, schema, forbidden flags, and build_argv leading-dash rejection match contract."""
    caps = {c.name: c for c in CORE_CAPABILITIES}
    assert len(caps) == 36
    defs = list_tool_definitions()
    assert len(defs) == 36
    assert len(_INPROCESS_TOOLS) == 28
    assert TOOL_NAME in caps and TOOL_NAME in _INPROCESS_TOOLS

    spec = _build_tool_spec(caps[TOOL_NAME])
    assert spec.subcommand == ("telemetry", "bundle")
    assert spec.json_flag is True
    assert spec.bool_flags == frozenset({"manifest"})
    assert spec.path_fields == frozenset({"verify_manifest", "verify_bundle"})
    assert spec.input_schema.get("additionalProperties") is False
    assert "output" not in spec.input_schema["properties"]
    assert set(spec.flag_map.values()).isdisjoint(FORBIDDEN_FLAGS)
    assert any(d["name"] == TOOL_NAME for d in defs)

    rig_dir = tmp_path / ".stigmerig"
    argv = build_argv(
        TOOL_NAME,
        {"manifest": False, "verify_bundle": "b.json", "min_entries": 2},
        rig_dir,
        python_executable="/custom/py",
    )
    assert argv == [
        "/custom/py", "-m", "stigmerig", "--rig-dir", str(rig_dir),
        "telemetry", "bundle", "--verify-bundle", "b.json", "--min-entries", "2", "--json",
    ]
    for field in ("verify_bundle", "verify_manifest"):
        for bad in ("-evil.json", " --manifest"):
            with pytest.raises(ValueError, match="cannot start with '-'"):
                build_argv(TOOL_NAME, {field: bad}, rig_dir)


def test_bundle_and_manifest_export_zero_mutation(tmp_path: Path) -> None:
    """Enterprise rig exports valid bundle and matching manifest with zero disk mutation."""
    root = tmp_path / "ent"
    _, db = _init_enterprise_rig(root)
    db.create_task("TSK-1", "Audited governance task")
    db.log_audit("TSK-1", "verify_step", "agent-1", "ok", payload="clean")
    cfg = load_guard_config(root)

    before = _snapshot_tree(root)
    _, bundle = _parse_inproc_json(_rpc(cfg, {}, req_id=1), expect_error=False)
    assert bundle["bundle_type"] == "stigmerig.governance.bundle.v1"
    assert bundle["ok"] is True
    assert bundle["degraded"] is False
    assert _HEX64_RE.fullmatch(bundle["content_sha256"])

    _, manifest = _parse_inproc_json(_rpc(cfg, {"manifest": True}, req_id=2), expect_error=False)
    assert manifest["manifest_type"] == "stigmerig.governance.bundle.manifest.v1"
    assert manifest["bundle_sha256"] == bundle["content_sha256"]
    assert manifest["audit_merkle_root"] == bundle["audit"]["merkle_root"]
    assert manifest["audit_entries"] == bundle["audit"]["entries"]
    assert _snapshot_tree(root) == before


def test_uninitialized_and_corrupt_db_safety(tmp_path: Path) -> None:
    """Uninitialized rig writes zero files; corrupt DBs degrade cleanly with zero tracebacks."""
    uninit_root = tmp_path / "uninit"
    uninit_rig = uninit_root / ".stigmerig"
    uninit_rig.mkdir(parents=True)
    _, uninit_bundle = _parse_inproc_json(_rpc(load_guard_config(uninit_root), {}, req_id=10), expect_error=False)
    assert uninit_bundle["ok"] is False
    assert uninit_bundle["audit"]["entries"] == 0
    assert list(uninit_rig.iterdir()) == []

    corrupt_root = tmp_path / "corrupt"
    corrupt_rig = corrupt_root / ".stigmerig"
    corrupt_rig.mkdir(parents=True)
    bad_bytes = b"not-sqlite-\x00\xff\xfe"
    (corrupt_rig / "queue.db").write_bytes(bad_bytes)
    (corrupt_rig / "audit.db").write_bytes(bad_bytes)
    raw_corrupt, corrupt_bundle = _parse_inproc_json(
        _rpc(load_guard_config(corrupt_root), {}, req_id=11),
        expect_error=False,
    )
    assert "Traceback" not in raw_corrupt
    assert corrupt_bundle["ok"] is False
    assert corrupt_bundle["degraded"] is True


def test_verify_bundle_and_manifest_modes_and_chdir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """verify_bundle works outside repo on uninit rig; tampered hash and drifted rig fail closed."""
    ent_root = tmp_path / "ent_verify"
    _, db = _init_enterprise_rig(ent_root)
    db.create_task("TSK-V1", "Verify target task")
    db.log_audit("TSK-V1", "step_1", "agent-1", "ok")
    ent_cfg = load_guard_config(ent_root)

    _, bundle = _parse_inproc_json(_rpc(ent_cfg, {}, req_id=20), expect_error=False)
    _, manifest = _parse_inproc_json(_rpc(ent_cfg, {"manifest": True}, req_id=21), expect_error=False)
    _write_json(ent_root / "manifest.json", manifest)

    _, mf_ok = _parse_inproc_json(_rpc(ent_cfg, {"verify_manifest": "manifest.json"}, req_id=22), expect_error=False)
    assert mf_ok["verified"] is True

    db.log_audit("TSK-V1", "drift_step", "agent-1", "ok")
    raw_drift, mf_drift = _parse_inproc_json(
        _rpc(ent_cfg, {"verify_manifest": "manifest.json"}, req_id=23),
        expect_error=True,
    )
    assert raw_drift.startswith("Exit code 1\n")
    assert mf_drift["verified"] is False

    uninit_root = tmp_path / "offline_uninit"
    (uninit_root / ".stigmerig").mkdir(parents=True)
    _write_json(uninit_root / "bundle.json", bundle)
    _write_json(uninit_root / "manifest.json", manifest)
    tampered = json.loads(json.dumps(bundle))
    tampered["content_sha256"] = ("0" if bundle["content_sha256"][0] != "0" else "1") + bundle["content_sha256"][1:]
    _write_json(uninit_root / "tampered.json", tampered)
    outside_dir = tmp_path / "outside_cwd"
    outside_dir.mkdir()
    monkeypatch.chdir(outside_dir)

    uninit_cfg = load_guard_config(uninit_root)
    _, vb_ok = _parse_inproc_json(_rpc(uninit_cfg, {"verify_bundle": "bundle.json"}, req_id=24), expect_error=False)
    assert vb_ok["verified"] is True and vb_ok["ok"] is True

    _, pair_ok = _parse_inproc_json(
        _rpc(uninit_cfg, {"verify_bundle": "bundle.json", "verify_manifest": "manifest.json"}, req_id=25),
        expect_error=False,
    )
    assert pair_ok["verified"] is True and pair_ok["bundle_sha256_match"] is True

    raw_bad, vb_bad = _parse_inproc_json(_rpc(uninit_cfg, {"verify_bundle": "tampered.json"}, req_id=26), expect_error=True)
    assert raw_bad.startswith("Exit code 1\n")
    assert vb_bad["verified"] is False
    assert vb_bad["error"] == "content_sha256_mismatch"


def test_verify_min_entries_and_flag_conflicts(tmp_path: Path) -> None:
    """min_entries floor, invalid min_entries values, and manifest+verify conflicts are enforced."""
    root = tmp_path / "min_ent"
    _, db = _init_enterprise_rig(root)
    db.create_task("TSK-M1", "Min entries task")
    db.log_audit("TSK-M1", "step_a", "agent-1", "ok")
    cfg = load_guard_config(root)

    _, bundle = _parse_inproc_json(_rpc(cfg, {}, req_id=30), expect_error=False)
    _, manifest = _parse_inproc_json(_rpc(cfg, {"manifest": True}, req_id=31), expect_error=False)
    _write_json(root / "bundle.json", bundle)
    _write_json(root / "manifest.json", manifest)
    n_entries = bundle["audit"]["entries"]

    modes = (
        {"verify_bundle": "bundle.json"},
        {"verify_manifest": "manifest.json"},
        {"verify_bundle": "bundle.json", "verify_manifest": "manifest.json"},
    )
    for idx, base in enumerate(modes):
        _, ok_res = _parse_inproc_json(_rpc(cfg, {**base, "min_entries": n_entries}, req_id=32 + idx), expect_error=False)
        assert ok_res["verified"] is True and ok_res["min_entries_ok"] is True

        raw_low, low_res = _parse_inproc_json(
            _rpc(cfg, {**base, "min_entries": n_entries + 1}, req_id=35 + idx),
            expect_error=True,
        )
        assert raw_low.startswith("Exit code 1\n")
        assert low_res["verified"] is False
        assert low_res["error"] == "audit_entries_below_min_entries"

    bool_err = _rpc(cfg, {"verify_bundle": "bundle.json", "min_entries": True}, req_id=40)
    assert bool_err["error"]["code"] == -32602

    for req_id, bad_args in enumerate(
        (
            {"verify_bundle": "bundle.json", "min_entries": -1},
            {"min_entries": 1},
            {"manifest": True, "verify_bundle": "bundle.json"},
            {"manifest": True, "verify_manifest": "manifest.json"},
        ),
        start=41,
    ):
        resp = _rpc(cfg, bad_args, req_id=req_id)
        assert resp["result"]["isError"] is True
        assert resp["result"]["content"][0]["text"].startswith("Exit code 1\n")


def test_secret_redaction_and_forbidden_keys(tmp_path: Path) -> None:
    """Concatenated canary secrets and forbidden bundle keys never leak into bundle or manifest."""
    parent_marker = "SECRET_" + "RIG_PARENT_" + "9911"
    root = tmp_path / parent_marker
    s_api = "sk-" + "live-" + "canary-" + "987654"
    s_entropy = "Qm9Z" + "7xK2" + "vN4p" + "R8tL" + "1wC6" + "jF3h"
    s_pat = "CANARY_" + "PAT_" + "[0-9]{4}"
    s_desc = "CANARY_" + "DESC_" + "ALPHA"
    s_title = "CANARY_" + "TITLE_" + "8822"
    s_payload = "CANARY_" + "AUDIT_" + "7733"
    s_hint = "CANARY_" + "HINT_" + "6644"
    s_token = "CANARY_" + "TOKEN_" + "5555"

    rig_dir, db = _init_enterprise_rig(
        root,
        {
            "api_key": s_api,
            "x_opaque_key": s_entropy,
            "secrets": {"extra_patterns": [{"pattern": s_pat, "description": s_desc}]},
        },
    )
    db.create_task("TSK-RED-1", s_title)
    db.log_audit("TSK-RED-1", "verify_step", "agent-1", "ok", payload=s_payload)
    _write_json(
        rig_dir / "mcp_rbac_stats.json",
        {
            "schema_version": 1,
            "allow": 1,
            "deny": 2,
            "raw_token": s_token,
            "by_tool": {"my_tool": {"allow": 1, "deny": 2, "secret_hint": s_hint}},
            "by_role": {"reader": {"allow": 1, "deny": 2}},
            "by_reason": {"allowed": 1, "denied_policy": 2},
            "updated_at": "2026-12-19T00:00:00Z",
        },
    )
    cfg = load_guard_config(root)

    raw_bundle, bundle = _parse_inproc_json(_rpc(cfg, {}, req_id=50), expect_error=False)
    raw_manifest, _ = _parse_inproc_json(_rpc(cfg, {"manifest": True}, req_id=51), expect_error=False)
    for canary in (s_api, s_entropy, s_pat, s_desc, s_title, s_payload, s_hint, s_token, parent_marker, str(rig_dir)):
        assert canary not in raw_bundle
        assert canary not in raw_manifest
    assert _collect_keys(bundle).isdisjoint(_FORBIDDEN_BUNDLE_KEYS)


def test_airgap_sentinel_paths_and_rbac_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Airgap, sentinels, blocked/traversal/absolute verify paths, RBAC, and policy check hold."""
    root = tmp_path / "airgap"
    _init_enterprise_rig(root, {"mcp": {"blocked_dirs": ["blocked_sub"]}})
    (root / "Restricted" / ".stigmerig").mkdir(parents=True)
    (root / "Restricted" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Sentinel\n", encoding="utf-8")
    vault_rig = root / "vault" / ".stigmerig"
    vault_rig.mkdir(parents=True)
    cfg = load_guard_config(root, allow_rigs=("vault/.stigmerig",))
    (vault_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Vault Sentinel\n", encoding="utf-8")
    (root / "guarded").mkdir()
    (root / "guarded" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Guarded\n", encoding="utf-8")
    (root / "blocked_sub").mkdir()

    for idx, rig_target in enumerate(("Restricted/.stigmerig", "vault/.stigmerig"), start=60):
        assert _rpc(cfg, {"rig_dir": rig_target}, req_id=idx)["error"]["code"] == -32001

    abs_file = str((tmp_path / "outside.json").resolve())
    req_id = 65
    for field in ("verify_bundle", "verify_manifest"):
        for bad_path in ("../escape.json", abs_file, "blocked_sub/item.json", "guarded/item.json"):
            req_id += 1
            assert _rpc(cfg, {field: bad_path}, req_id=req_id)["error"]["code"] == -32001

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "writer")
    role_root = tmp_path / "role_deny"
    _init_enterprise_rig(role_root, {"mcp": {"roles": {"writer": ["stigmerig_task_list"]}, "denied_tools": []}})
    assert _rpc(load_guard_config(role_root), {}, req_id=80)["error"]["code"] == -32001

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    denied_root = tmp_path / "denied_tool"
    _init_enterprise_rig(denied_root, {"mcp": {"roles": {"reader": [TOOL_NAME]}, "denied_tools": [TOOL_NAME]}})
    assert _rpc(load_guard_config(denied_root), {}, req_id=81)["error"]["code"] == -32001

    pol_root = tmp_path / "pol_ok"
    pol_rig, _ = _init_enterprise_rig(pol_root, {"mcp": {"allowed_tools": [TOOL_NAME, "stigmerig_policy_check"]}})
    direct = validate_rig_policy(pol_rig)
    assert direct["exit_code"] == 0
    assert not any(iss["code"] == "unknown_mcp_tool" for iss in direct["issues"])
    _, pol_mcp = _parse_inproc_json(
        _rpc(load_guard_config(pol_root), {}, req_id=82, tool_name="stigmerig_policy_check"),
        expect_error=False,
    )
    assert pol_mcp["exit_code"] == 0 and pol_mcp["status"] == "PASS"


def _make_dir_link(target: Path, link_path: Path) -> None:
    try:
        os.symlink(target, link_path, target_is_directory=True)
    except OSError:
        import _winapi

        _winapi.CreateJunction(str(target), str(link_path))


def test_symlink_rig_and_verify_path_blocked(tmp_path: Path) -> None:
    """Symlinked/junctioned rig_dir and verify_bundle/verify_manifest parent dirs fail closed."""
    root = tmp_path / "sym_root"
    _init_enterprise_rig(root)
    outside_rig = tmp_path / "outside_rig"
    outside_rig.mkdir()
    real_dir = root / "real_dir"
    _write_json(real_dir / "bundle.json", {"bundle_type": "stigmerig.governance.bundle.v1"})
    _write_json(real_dir / "manifest.json", {"manifest_type": "stigmerig.governance.bundle.manifest.v1"})
    link_rig = root / "link_rig"
    link_dir = root / "link_dir"
    _make_dir_link(outside_rig, link_rig)
    _make_dir_link(real_dir, link_dir)

    cfg = load_guard_config(root)
    assert _rpc(cfg, {"rig_dir": "link_rig"}, req_id=90)["error"]["code"] == -32001
    for req_id, field, fname in ((91, "verify_bundle", "bundle.json"), (92, "verify_manifest", "manifest.json")):
        sym_resp = _rpc(cfg, {field: f"link_dir/{fname}"}, req_id=req_id)
        assert sym_resp["error"]["code"] == -32001 and "symlink" in sym_resp["error"]["message"].lower()


def test_zero_stdout_and_explicit_runner(tmp_path: Path) -> None:
    """In-process calls emit zero stdout bytes and explicit runner= receives exact CLI argv."""
    root = tmp_path / "stdout_runner"
    _init_enterprise_rig(root)
    cfg = load_guard_config(root)
    _, bundle = _parse_inproc_json(_rpc(cfg, {}, req_id=100), expect_error=False)
    _, manifest = _parse_inproc_json(_rpc(cfg, {"manifest": True}, req_id=101), expect_error=False)
    _write_json(root / "bundle.json", bundle)
    _write_json(root / "manifest.json", manifest)

    buf = io.StringIO()
    with redirect_stdout(buf):
        for idx, args in enumerate(
            ({}, {"manifest": True}, {"verify_bundle": "bundle.json"}, {"verify_manifest": "manifest.json"}),
            start=102,
        ):
            assert _rpc(cfg, args, req_id=idx)["result"]["isError"] is False
    assert buf.getvalue() == ""

    recorded: list[tuple[list[str], dict[str, Any]]] = []

    def _mock_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 0, stdout='{"ok": true, "mocked": true}', stderr="")

    calls = (
        {},
        {"manifest": True},
        {"verify_bundle": "bundle.json", "min_entries": 0},
        {"verify_manifest": "manifest.json"},
    )
    for idx, args in enumerate(calls, start=110):
        _, parsed = _parse_inproc_json(_rpc(cfg, args, req_id=idx, runner=_mock_runner), expect_error=False)
        assert parsed["mocked"] is True

    assert [argv[5:] for argv, _ in recorded] == [
        ["telemetry", "bundle", "--json"],
        ["telemetry", "bundle", "--manifest", "--json"],
        ["telemetry", "bundle", "--verify-bundle", "bundle.json", "--min-entries", "0", "--json"],
        ["telemetry", "bundle", "--verify-manifest", "manifest.json", "--json"],
    ]
    assert all(kw["cwd"] == str(root.resolve()) and kw["shell"] is False for _, kw in recorded)
