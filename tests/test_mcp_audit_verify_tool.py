"""Hermetic unit tests for MCP tool `stigmerig_audit_verify`."""

from __future__ import annotations

from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import re
import contextlib
import sqlite3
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
from stigmerig.nist_report import anchor_witness_to_git_tag, build_audit_witness  # noqa: E402
from stigmerig.policy import validate_rig_policy  # noqa: E402

TOOL_NAME = "stigmerig_audit_verify"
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


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "core.fsmonitor=false", *args],
        cwd=str(repo),
        check=True,
        capture_output=True,
        text=True,
    )


def _init_git_rig(repo: Path) -> tuple[Path, StigmeRigDB]:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-b", "main")
    cfg_text = (repo / ".git" / "config").read_text(encoding="utf-8")
    (repo / ".git" / "config").write_text(
        cfg_text + "[user]\n\tname = Test Witness\n\temail = witness@example.local\n[tag]\n\tgpgSign = false\n[commit]\n\tgpgSign = false\n",
        encoding="utf-8",
    )
    _git(repo, "commit", "--allow-empty", "--no-gpg-sign", "-m", "init")
    return _init_enterprise_rig(repo)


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
        session_id="mcp-audit-verify-test",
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


def _write_json(path: Path, data: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def _make_dir_link(target: Path, link_path: Path) -> None:
    try:
        os.symlink(target, link_path, target_is_directory=True)
    except OSError:
        import _winapi

        _winapi.CreateJunction(str(target), str(link_path))


def test_catalog_schema_and_build_argv_contract(tmp_path: Path) -> None:
    """Catalog, schema, forbidden flags, build_argv mappings, and type/dash guards hold."""
    caps = {c.name: c for c in CORE_CAPABILITIES}
    assert len(caps) == 36
    assert len(list_tool_definitions()) == 36
    assert len(_INPROCESS_TOOLS) == 28
    assert TOOL_NAME in caps and TOOL_NAME in _INPROCESS_TOOLS

    spec = _build_tool_spec(caps[TOOL_NAME])
    assert spec.subcommand == ("audit", "verify")
    assert spec.json_flag is True
    assert spec.path_fields == frozenset({"witness"})
    assert spec.input_schema.get("additionalProperties") is False
    assert set(spec.flag_map.values()).isdisjoint(FORBIDDEN_FLAGS)

    rig_dir = tmp_path / ".stigmerig"
    prefix = ["/custom/py", "-m", "stigmerig", "--rig-dir", str(rig_dir), "audit", "verify"]
    cases = (
        ({}, [*prefix, "--json"]),
        ({"witness": "w.json"}, [*prefix, "--witness", "w.json", "--json"]),
        ({"min_entries": 3}, [*prefix, "--min-entries", "3", "--json"]),
        ({"witness": "w.json", "min_entries": 3}, [*prefix, "--witness", "w.json", "--min-entries", "3", "--json"]),
    )
    for args, expected in cases:
        assert build_argv(TOOL_NAME, args, rig_dir, python_executable="/custom/py") == expected

    with pytest.raises(ValueError, match="cannot start with '-'"):
        build_argv(TOOL_NAME, {"witness": "-evil.json"}, rig_dir)

    _init_enterprise_rig(tmp_path)
    assert _rpc(load_guard_config(tmp_path), {"min_entries": True}, req_id=1)["error"]["code"] == -32602


def test_chain_only_valid_tampered_and_min_entries(tmp_path: Path) -> None:
    """Chain-only verification validates hash chain, min_entries floor, negatives, and DB tampering."""
    root = tmp_path / "chain"
    _, db = _init_enterprise_rig(root)
    db.log_audit("TSK-1", "verify", "agent-a", "verified", payload="one")
    db.log_audit("TSK-2", "verify", "agent-a", "verified", payload="two")
    cfg = load_guard_config(root)

    _, base = _parse_inproc_json(_rpc(cfg, {}, req_id=10), expect_error=False)
    assert base["ok"] is True and _HEX64_RE.fullmatch(base["merkle_root"])
    n_entries = int(base["entries"])
    assert n_entries >= 2

    _, ok_floor = _parse_inproc_json(_rpc(cfg, {"min_entries": n_entries}, req_id=11), expect_error=False)
    assert ok_floor["ok"] is True and ok_floor["chain_ok"] is True and ok_floor["min_entries_ok"] is True

    raw_high, high = _parse_inproc_json(_rpc(cfg, {"min_entries": n_entries + 1}, req_id=12), expect_error=True)
    assert raw_high.startswith("Exit code 1\n")
    assert high["ok"] is False and high["chain_ok"] is True and high["min_entries_ok"] is False

    neg_resp = _rpc(cfg, {"min_entries": -1}, req_id=13)
    assert neg_resp["result"]["isError"] is True
    assert "Traceback" not in neg_resp["result"]["content"][0]["text"]

    with contextlib.closing(sqlite3.connect(str(db.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
            conn.execute("UPDATE audit_log SET action = 'tampered' WHERE id = 1")
            conn.commit()

    _, tamp_zero = _parse_inproc_json(_rpc(cfg, {"min_entries": 0}, req_id=14), expect_error=True)
    assert tamp_zero["ok"] is False and tamp_zero["chain_ok"] is False and tamp_zero["min_entries_ok"] is False


def test_witness_verification_prefix_growth_anchor_and_chdir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Witness verification handles prefix growth, chdir outside repo, git-tag anchors, and bad witnesses."""
    repo = tmp_path / "repo"
    rig_dir, db = _init_git_rig(repo)
    db.log_audit("TSK-W1", "verify", "agent-a", "verified", payload="e1")
    cfg = load_guard_config(repo)

    _write_json(repo / "witness.json", build_audit_witness(rig_dir))
    _, w_ok = _parse_inproc_json(_rpc(cfg, {"witness": "witness.json"}, req_id=20), expect_error=False)
    assert w_ok["ok"] is True and w_ok["witness"]["prefix_only"] is False

    db.log_audit("TSK-W2", "verify", "agent-a", "verified", payload="e2")
    outside = tmp_path / "outside_cwd"
    outside.mkdir()
    monkeypatch.chdir(outside)
    _, w_grow = _parse_inproc_json(_rpc(cfg, {"witness": "witness.json"}, req_id=21), expect_error=False)
    assert w_grow["ok"] is True and w_grow["witness"]["prefix_only"] is True

    anchored = anchor_witness_to_git_tag(rig_dir, build_audit_witness(rig_dir), "witness/v1")
    _write_json(repo / "anchored.json", anchored)
    _, anc_ok = _parse_inproc_json(_rpc(cfg, {"witness": "anchored.json"}, req_id=22), expect_error=False)
    assert anc_ok["ok"] is True and anc_ok["witness"]["anchor_verified"] is True

    missing_tag = json.loads(json.dumps(anchored))
    missing_tag["anchor"]["ref"] = "witness/missing"
    _write_json(repo / "missing_tag.json", missing_tag)
    _, anc_miss = _parse_inproc_json(_rpc(cfg, {"witness": "missing_tag.json"}, req_id=23), expect_error=True)
    assert anc_miss["ok"] is False and anc_miss["witness"]["anchor_verified"] is False

    _git(repo, "tag", "-a", "witness/mismatch", "-m", json.dumps({"merkle_root": "f" * 64}))
    mismatch_tag = json.loads(json.dumps(anchored))
    mismatch_tag["anchor"]["ref"] = "witness/mismatch"
    _write_json(repo / "mismatch_tag.json", mismatch_tag)
    _, anc_bad = _parse_inproc_json(_rpc(cfg, {"witness": "mismatch_tag.json"}, req_id=24), expect_error=True)
    assert anc_bad["ok"] is False and anc_bad["witness"]["anchor_verified"] is False

    (repo / "corrupt.json").write_text("{not-json", encoding="utf-8")
    tampered_wit = json.loads(json.dumps(anchored))
    orig = tampered_wit["audit_chain"]["merkle_root"]
    tampered_wit["audit_chain"]["merkle_root"] = ("0" if orig[0] != "0" else "1") + orig[1:]
    _write_json(repo / "bad_merkle.json", tampered_wit)
    for idx, bad_wit in enumerate(("absent.json", "corrupt.json", "bad_merkle.json"), start=25):
        _, fail = _parse_inproc_json(_rpc(cfg, {"witness": bad_wit}, req_id=idx), expect_error=True)
        assert fail["ok"] is False and fail["witness"]["ok"] is False


def test_uninitialized_corrupt_and_zero_secret_echo(tmp_path: Path) -> None:
    """Uninitialized rig writes zero files; corrupt DB fails safely; zero mutation or secret echo."""
    uninit = tmp_path / "uninit"
    uninit_rig = uninit / ".stigmerig"
    uninit_rig.mkdir(parents=True)
    uninit_resp = _rpc(load_guard_config(uninit), {}, req_id=30)
    assert uninit_resp["result"]["isError"] is True
    assert "Uninitialized StigmeRig directory" in uninit_resp["result"]["content"][0]["text"]
    assert list(uninit_rig.iterdir()) == []

    corrupt = tmp_path / "corrupt"
    corrupt_rig = corrupt / ".stigmerig"
    corrupt_rig.mkdir(parents=True)
    (corrupt_rig / "queue.db").write_bytes(b"sqlite-placeholder")
    (corrupt_rig / "audit.db").write_bytes(b"not-sqlite-\x00\xff\xfe")
    raw_c, data_c = _parse_inproc_json(_rpc(load_guard_config(corrupt), {}, req_id=31), expect_error=True)
    assert "Traceback" not in raw_c and data_c["ok"] is False

    secret_root = tmp_path / "secret_root"
    s_api = "sk-" + "live-" + "canary-" + "987654"
    s_payload = "CANARY_" + "AUDIT_" + "7733"
    s_wit = "CANARY_" + "WIT_" + "5511"
    rig_dir, db = _init_enterprise_rig(secret_root, {"api_key": s_api})
    db.log_audit("TSK-SEC-1", "verify", "agent-a", "verified", payload=s_payload)
    _write_json(secret_root / "witness.json", build_audit_witness(rig_dir))
    (secret_root / "bad_wit.json").write_text(f'{{"broken": "{s_wit}"', encoding="utf-8")

    cfg = load_guard_config(secret_root)
    before = _snapshot_tree(secret_root)
    outputs = [
        _rpc(cfg, {}, req_id=32)["result"]["content"][0]["text"],
        _rpc(cfg, {"min_entries": 1}, req_id=33)["result"]["content"][0]["text"],
        _rpc(cfg, {"witness": "witness.json"}, req_id=34)["result"]["content"][0]["text"],
        _rpc(cfg, {"witness": "bad_wit.json"}, req_id=35)["result"]["content"][0]["text"],
    ]
    assert _snapshot_tree(secret_root) == before
    for out_text in outputs:
        for canary in (s_api, s_payload, s_wit):
            assert canary not in out_text


def test_airgap_sentinels_symlinks_rbac_and_policy_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Airgap, sentinels, blocked/symlink paths, RBAC, and policy_check enforce containment."""
    root = tmp_path / "airgap"
    _init_enterprise_rig(root, {"mcp": {"blocked_dirs": ["blocked_sub"]}})
    (root / "Restricted" / ".stigmerig").mkdir(parents=True)
    (root / "Restricted" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Sentinel\n", encoding="utf-8")
    vault_rig = root / "vault" / ".stigmerig"
    vault_rig.mkdir(parents=True)
    cfg = load_guard_config(root, allow_rigs=("vault/.stigmerig",))
    (vault_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Vault\n", encoding="utf-8")
    (root / "guarded").mkdir()
    (root / "guarded" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Guarded\n", encoding="utf-8")
    (root / "blocked_sub").mkdir()

    for idx, rig_arg in enumerate(("Restricted/.stigmerig", "vault/.stigmerig"), start=40):
        assert _rpc(cfg, {"rig_dir": rig_arg}, req_id=idx)["error"]["code"] == -32001

    abs_wit = str((tmp_path / "outside.json").resolve())
    for idx, bad_wit in enumerate(("../escape.json", abs_wit, "blocked_sub/w.json", "guarded/w.json"), start=42):
        assert _rpc(cfg, {"witness": bad_wit}, req_id=idx)["error"]["code"] == -32001

    outside_rig = tmp_path / "outside_rig"
    outside_rig.mkdir()
    _write_json(root / "real_dir" / "witness.json", {"receipt_type": "stigmerig.audit.witness.v1"})
    _make_dir_link(outside_rig, root / "link_rig")
    _make_dir_link(root / "real_dir", root / "link_dir")
    assert _rpc(cfg, {"rig_dir": "link_rig"}, req_id=46)["error"]["code"] == -32001
    sym_resp = _rpc(cfg, {"witness": "link_dir/witness.json"}, req_id=47)
    assert sym_resp["error"]["code"] == -32001 and "symlink" in sym_resp["error"]["message"].lower()

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "writer")
    role_root = tmp_path / "role_deny"
    _init_enterprise_rig(role_root, {"mcp": {"roles": {"writer": ["stigmerig_task_list"]}, "denied_tools": []}})
    assert _rpc(load_guard_config(role_root), {}, req_id=48)["error"]["code"] == -32001

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "reader")
    deny_root = tmp_path / "tool_deny"
    _init_enterprise_rig(deny_root, {"mcp": {"roles": {"reader": [TOOL_NAME]}, "denied_tools": [TOOL_NAME]}})
    assert _rpc(load_guard_config(deny_root), {}, req_id=49)["error"]["code"] == -32001

    pol_root = tmp_path / "pol_ok"
    pol_rig, _ = _init_enterprise_rig(pol_root, {"mcp": {"allowed_tools": [TOOL_NAME, "stigmerig_policy_check"]}})
    direct = validate_rig_policy(pol_rig)
    assert direct["exit_code"] == 0
    assert not any(iss["code"] == "unknown_mcp_tool" for iss in direct["issues"])


def test_zero_stdout_and_explicit_runner_parity(tmp_path: Path) -> None:
    """In-process calls emit zero stdout bytes and explicit runner= receives expected argv."""
    root = tmp_path / "runner_parity"
    rig_dir, db = _init_enterprise_rig(root)
    db.log_audit("TSK-R1", "verify", "agent-a", "verified", payload="ok")
    _write_json(root / "witness.json", build_audit_witness(rig_dir))
    cfg = load_guard_config(root)

    buf = io.StringIO()
    with redirect_stdout(buf):
        for idx, args in enumerate(({}, {"min_entries": 1}, {"witness": "witness.json"}), start=60):
            assert _rpc(cfg, args, req_id=idx)["result"]["isError"] is False
    assert buf.getvalue() == ""

    recorded: list[tuple[list[str], dict[str, Any]]] = []

    def _mock_runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 0, stdout='{"ok": true, "mocked": true}', stderr="")

    _, parsed = _parse_inproc_json(
        _rpc(cfg, {"witness": "witness.json", "min_entries": 1}, req_id=65, runner=_mock_runner),
        expect_error=False,
    )
    assert parsed["mocked"] is True
    assert len(recorded) == 1
    argv, kwargs = recorded[0]
    assert argv[5:] == ["audit", "verify", "--witness", "witness.json", "--min-entries", "1", "--json"]
    assert kwargs["cwd"] == str(root.resolve()) and kwargs["shell"] is False
