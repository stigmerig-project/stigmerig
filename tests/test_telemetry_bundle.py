"""Hermetic unit tests for Cycle 13 Track A: `stigmerig telemetry bundle`."""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, cli_dispatch  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.ui_actions import build_governance_bundle  # noqa: E402

_FORBIDDEN_BUNDLE_KEYS = frozenset(
    {
        "payload",
        "payload_hash",
        "rig_dir",
        "rig_id",
        "fix",
        "msg",
        "message",
        "next_action",
        "next_tier_diff",
    }
)


def _snapshot_tree(root: Path) -> dict[str, tuple[int, str]]:
    """Capture relative file paths, byte sizes, and SHA-256 digests under root."""
    snap: dict[str, tuple[int, str]] = {}
    for item in sorted(root.rglob("*")):
        if item.is_file():
            raw = item.read_bytes()
            snap[item.relative_to(root).as_posix()] = (len(raw), hashlib.sha256(raw).hexdigest())
    return snap


def _collect_keys(obj: Any) -> set[str]:
    """Recursively collect all dictionary keys inside a decoded JSON value."""
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(str(k))
            keys.update(_collect_keys(v))
    elif isinstance(obj, list):
        for item in obj:
            keys.update(_collect_keys(item))
    return keys


def _init_enterprise_rig(rig_dir: Path) -> StigmeRigDB:
    """Initialize an enterprise-profile rig cleanly via CLI."""
    rc = cli.main(["--rig-dir", str(rig_dir), "init", "--profile", "enterprise"])
    assert rc == 0
    return StigmeRigDB(rig_dir=rig_dir)


def test_telemetry_bundle_populated_enterprise_rig_and_zero_mutation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Populated enterprise rig emits compliant bounded bundle with zero filesystem mutation."""
    rig_dir = tmp_path / ".stigmerig"
    db = _init_enterprise_rig(rig_dir)
    db.create_task("TSK-1", "Sample enterprise governance task")
    for idx in range(12):
        db.log_audit("TSK-1", f"action_{idx:02d}", "agent-1", "ok", payload=f"note-{idx}")

    rbac_stats = {
        "schema_version": 1,
        "allow": 10,
        "deny": 14,
        "by_tool": {f"tool_{i:02d}": {"allow": 1, "deny": i + 1} for i in range(7)},
        "by_role": {f"role_{i:02d}": {"allow": 1, "deny": i + 1} for i in range(7)},
        "by_reason": {"allowed": 10, **{f"reason_{i:02d}": i + 1 for i in range(7)}},
        "updated_at": "2026-12-19T00:00:00Z",
    }
    (rig_dir / "mcp_rbac_stats.json").write_text(json.dumps(rbac_stats, indent=2), encoding="utf-8")
    capsys.readouterr()

    before = _snapshot_tree(tmp_path)
    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--json"])
    captured = capsys.readouterr()
    after = _snapshot_tree(tmp_path)

    assert rc == 0
    assert captured.err == ""
    assert after == before

    bundle = json.loads(captured.out)
    assert bundle["bundle_type"] == "stigmerig.governance.bundle.v1"
    assert bundle["schema_version"] == 1
    assert bundle["ok"] is True
    assert bundle["degraded"] is False
    assert {"doctor", "policy", "audit", "rbac", "nist"}.issubset(bundle.keys())

    assert len(bundle["doctor"]["issue_codes"]) <= 25
    assert len(bundle["policy"]["issue_codes"]) <= 25
    assert len(bundle["audit"]["top_actions"]) == 10
    assert len(bundle["rbac"]["top_denied_tools"]) == 5
    assert len(bundle["rbac"]["top_denied_roles"]) == 5
    assert len(bundle["rbac"]["top_deny_reasons"]) == 5
    assert len(bundle["nist"]["controls"]) == 7


def test_telemetry_bundle_uninitialized_rig_zero_files_created(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Empty uninitialized rig_dir reports unconfigured/not-ok without creating files."""
    rig_dir = tmp_path / "empty_rig"
    rig_dir.mkdir(parents=True)

    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--json"])
    captured = capsys.readouterr()

    assert rc == 0
    assert captured.err == ""
    bundle = json.loads(captured.out)
    assert bundle["bundle_type"] == "stigmerig.governance.bundle.v1"
    assert bundle["schema_version"] == 1
    assert bundle["ok"] is False
    assert bundle["policy"]["rig_json"] is False
    assert bundle["audit"]["entries"] == 0
    assert bundle["nist"]["summary"]["unconfigured"] == 7
    assert list(rig_dir.iterdir()) == []


def test_telemetry_bundle_corrupt_dbs_degraded_without_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Corrupt queue.db and audit.db fail soft with ok=False, degraded=True, and zero tracebacks."""
    rig_dir = tmp_path / "corrupt_rig"
    rig_dir.mkdir(parents=True)
    corrupt_bytes = b"not-a-sqlite-database-\x00\xff\xfe\xfd"
    (rig_dir / "queue.db").write_bytes(corrupt_bytes)
    (rig_dir / "audit.db").write_bytes(corrupt_bytes)

    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--json"])
    captured = capsys.readouterr()

    assert rc == 0
    assert "Traceback" not in captured.out
    assert "Traceback" not in captured.err
    bundle = json.loads(captured.out)
    assert bundle["ok"] is False
    assert bundle["degraded"] is True


def test_telemetry_bundle_strict_redaction_secrets_paths_and_forbidden_keys(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Planted secrets, paths, task titles, audit payloads, and forbidden keys never leak."""
    parent_marker = "SECRET_RIG_PARENT_9911"
    rig_dir = tmp_path / parent_marker / ".stigmerig"
    db = _init_enterprise_rig(rig_dir)

    secret_api_key = "sk-live-canary-api-key-9876543210"
    secret_high_entropy = "Qm9Z7xK2vN4pR8tL1wC6jF3hD5sA0gY9e"
    secret_extra_pat = "CANARY_SECRET_PAT_[0-9]{6}"
    secret_extra_desc = "CANARY_SECRET_DESC_ALPHA"
    secret_task_title = "CANARY_TASK_TITLE_SECRET_8822"
    secret_audit_payload = "CANARY_AUDIT_PAYLOAD_SECRET_7733"
    secret_rbac_hint = "CANARY_RBAC_HINT_SECRET_6644"
    secret_rbac_extra = "CANARY_RBAC_RAW_SECRET_5555"

    rig_cfg = json.loads((rig_dir / "rig.json").read_text(encoding="utf-8"))
    rig_cfg["api_key"] = secret_api_key
    rig_cfg["x_opaque_high_entropy_key"] = secret_high_entropy
    rig_cfg["secrets"] = {
        "extra_patterns": [{"pattern": secret_extra_pat, "description": secret_extra_desc}]
    }
    (rig_dir / "rig.json").write_text(json.dumps(rig_cfg, indent=2), encoding="utf-8")

    db.create_task("TSK-REDACT-1", secret_task_title)
    db.log_audit("TSK-REDACT-1", "verify_step", "agent-1", "ok", payload=secret_audit_payload)

    (rig_dir / "mcp_rbac_stats.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "allow": 1,
                "deny": 2,
                "raw_token": secret_rbac_extra,
                "by_tool": {"my_tool": {"allow": 1, "deny": 2, "secret_hint": secret_rbac_hint}},
                "by_role": {"reader": {"allow": 1, "deny": 2}},
                "by_reason": {"allowed": 1, "denied_policy": 2},
                "updated_at": "2026-12-19T00:00:00Z",
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    capsys.readouterr()

    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--json"])
    captured = capsys.readouterr()

    assert rc == 0
    serialized = captured.out
    bundle = json.loads(serialized)

    for canary in (
        secret_api_key,
        secret_high_entropy,
        secret_extra_pat,
        secret_extra_desc,
        secret_task_title,
        secret_audit_payload,
        secret_rbac_hint,
        secret_rbac_extra,
        parent_marker,
        str(rig_dir),
    ):
        assert canary not in serialized

    found_keys = _collect_keys(bundle)
    assert found_keys.isdisjoint(_FORBIDDEN_BUNDLE_KEYS)


@pytest.mark.parametrize(
    ("sentinel_name", "in_ancestor"),
    [
        ("DO_NOT_READ_UNLESS_REQUESTED.md", False),
        ("do_not_read_unless_requested.MD", False),
        ("Do_Not_Read_Unless_Requested.md", True),
    ],
)
def test_telemetry_bundle_blocks_sentinel_directory_and_ancestors(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    sentinel_name: str,
    in_ancestor: bool,
) -> None:
    """Sentinel files in rig_dir or any ancestor fail closed with exit 1 and no output file."""
    rig_dir = tmp_path / "vault" / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    sentinel_target = (rig_dir.parent if in_ancestor else rig_dir) / sentinel_name
    sentinel_target.write_text("restricted sentinel\n", encoding="utf-8")
    out_file = tmp_path / "out" / "bundle.json"
    capsys.readouterr()

    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--output", str(out_file)])
    captured = capsys.readouterr()

    assert rc == 1
    assert captured.out == ""
    assert "sentinel" in captured.err.lower()
    assert not out_file.exists()


def test_telemetry_bundle_blocks_symlink_rig_dir_and_chain(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Symlink rig_dir and multi-level symlink chains fail closed with exit 1 and zero output."""
    real_rig = tmp_path / "real_rig"
    _init_enterprise_rig(real_rig)
    link1 = tmp_path / "link1"
    link2 = tmp_path / "link2"
    link3 = tmp_path / "link3"
    try:
        os.symlink(real_rig, link1, target_is_directory=True)
        os.symlink(link1, link2, target_is_directory=True)
        os.symlink(link2, link3, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Symlinks unavailable in test environment: {exc}")

    capsys.readouterr()
    for idx, candidate in enumerate((link1, link3), start=1):
        out_file = tmp_path / f"bundle_{idx}.json"
        rc = cli.main(["--rig-dir", str(candidate), "telemetry", "bundle", "--output", str(out_file)])
        captured = capsys.readouterr()

        assert rc == 1
        assert captured.out == ""
        assert "symlink" in captured.err.lower()
        assert not out_file.exists()

    with pytest.raises(PermissionError, match="symlink"):
        build_governance_bundle(real_rig, raw_rig_dir=link3)


def test_telemetry_bundle_output_writes_atomically_and_matches_stdout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Valid --output outside rig_dir writes JSON atomically via cli._write_output."""
    rig_dir = tmp_path / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    out_file = tmp_path / "exports" / "governance_bundle.json"
    capsys.readouterr()

    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--output", str(out_file)])
    captured = capsys.readouterr()

    assert rc == 0
    assert captured.err == ""
    assert out_file.is_file()
    assert json.loads(out_file.read_text(encoding="utf-8")) == json.loads(captured.out)
    leftover_tmp = [p for p in out_file.parent.iterdir() if p != out_file]
    assert leftover_tmp == []

    direct_out = tmp_path / "exports" / "direct_write.json"
    cli._write_output(str(direct_out), '{"atomic": true}\n', rig_dir)
    assert direct_out.read_text(encoding="utf-8") == '{"atomic": true}\n'


@pytest.mark.parametrize(
    "bad_output",
    [
        "../x.json",
        ".git/x.json",
        ".worktrees/x.json",
        ".env.local",
    ],
)
def test_telemetry_bundle_output_rejects_unsafe_relative_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_output: str,
) -> None:
    """Unsafe --output targets fail with exit 1 and write no file."""
    ws = tmp_path / "workspace"
    rig_dir = ws / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    monkeypatch.chdir(ws)
    capsys.readouterr()

    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--output", bad_output])
    captured = capsys.readouterr()

    assert rc == 1
    assert captured.out == ""
    assert captured.err.strip() != ""
    assert not (ws / bad_output).exists()


def test_telemetry_bundle_output_rejects_inside_rig_dir(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """--output path inside active rig_dir is rejected with exit 1 and no file written."""
    rig_dir = tmp_path / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    inside_out = rig_dir / "bundle.json"
    capsys.readouterr()

    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--output", str(inside_out)])
    captured = capsys.readouterr()

    assert rc == 1
    assert captured.out == ""
    assert "must not reside inside active rig" in captured.err
    assert not inside_out.exists()


def test_telemetry_bundle_output_rejects_symlinked_parent_dir(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """--output targeting a symlinked parent directory is rejected with exit 1."""
    rig_dir = tmp_path / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    real_out = tmp_path / "real_out"
    real_out.mkdir()
    link_out = tmp_path / "link_out"
    try:
        os.symlink(real_out, link_out, target_is_directory=True)
    except OSError as exc:
        pytest.skip(f"Symlinks unavailable in test environment: {exc}")

    capsys.readouterr()
    out_file = link_out / "x.json"
    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--output", str(out_file)])
    captured = capsys.readouterr()

    assert rc == 1
    assert captured.out == ""
    assert "symlink" in captured.err.lower()
    assert not (real_out / "x.json").exists()


@pytest.mark.parametrize(
    "argv",
    [
        ["telemetry", "bundle"],
        ["telemetry", "bundle", "--json"],
        ["telemetry", "bundle", "--output", "out/bundle.json"],
        ["telemetry", "bundle", "--output=out/bundle.json"],
        ["--rig-dir", "/tmp/rig_a", "telemetry", "bundle", "--json", "--output", "out.json"],
        ["--rig-dir=/tmp/rig_b", "telemetry", "bundle", "--output=out.json"],
    ],
)
def test_telemetry_bundle_fast_path_parser_parity(argv: list[str]) -> None:
    """try_fast_stateless_argv matches build_parser().parse_args for telemetry bundle."""
    parser = cli.build_parser()
    fast_ns = cli_dispatch.try_fast_stateless_argv(argv)
    slow_ns = parser.parse_args(argv)

    assert fast_ns is not None
    assert vars(fast_ns) == vars(slow_ns)
    assert cli_dispatch.try_fast_stateless_argv(["telemetry", "bundle", "--unknown-flag"]) is None
