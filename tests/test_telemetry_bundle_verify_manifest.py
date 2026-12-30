"""Hermetic unit tests for Cycle 15 Track A: `stigmerig telemetry bundle --verify-manifest`."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, cli_dispatch, db as db_mod, ui_actions  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.ui_actions import (  # noqa: E402
    _classify_manifest_mismatch,
    build_governance_bundle,
    validate_bundle_manifest_schema,
    verify_governance_bundle_manifest,
)

_FORBIDDEN_VERIFY_KEYS = frozenset(
    {
        "payload",
        "payload_hash",
        "rig_dir",
        "rig_id",
        "msg",
        "message",
        "fix",
    }
)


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


def _flip_hex_char(digest: str) -> str:
    """Flip the leading hex character of a 64-char SHA-256 hex digest."""
    first = "0" if digest[0].lower() != "0" else "1"
    return first + digest[1:]


def _emit_manifest(rig_dir: Path, capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    """Emit a governance bundle manifest via CLI and return its parsed dict."""
    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--manifest", "--json"])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    return json.loads(captured.out)


def test_verify_manifest_round_trip_and_volatile_immunity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Valid round-trip passes even when generated_at and doctor.elapsed_ms change, with no forbidden keys."""
    parent_marker = "CANARY_RIG_PARENT_4411"
    rig_dir = tmp_path / parent_marker / ".stigmerig"
    db = _init_enterprise_rig(rig_dir)
    db.create_task("TSK-1", "Sample governance verification task")
    db.log_audit("TSK-1", "verify_step", "agent-1", "ok", payload="audit-entry-1")
    capsys.readouterr()

    orig_project_doctor = ui_actions._project_doctor_bundle
    current_ts = "2026-12-19T01:00:00Z"
    current_elapsed = 1.25

    monkeypatch.setattr(ui_actions, "utc_now_iso", lambda: current_ts)

    def _patched_doctor(target_rig_dir: Path) -> dict[str, Any]:
        doc = orig_project_doctor(target_rig_dir)
        doc["elapsed_ms"] = current_elapsed
        return doc

    monkeypatch.setattr(ui_actions, "_project_doctor_bundle", _patched_doctor)

    bundle_emit = build_governance_bundle(rig_dir)
    manifest_path = tmp_path / "manifest.json"
    rc_emit = cli.main(
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--manifest", "--output", str(manifest_path)]
    )
    emit_cap = capsys.readouterr()
    assert rc_emit == 0
    assert emit_cap.err == ""
    assert manifest_path.is_file()

    # Mutate volatile fields between emission and verification.
    current_ts = "2026-12-19T09:45:12Z"
    current_elapsed = 98.75
    bundle_live = build_governance_bundle(rig_dir)
    assert bundle_live["generated_at"] != bundle_emit["generated_at"]
    assert bundle_live["doctor"]["elapsed_ms"] != bundle_emit["doctor"]["elapsed_ms"]

    verify_out = tmp_path / "verify_out.json"
    rc = cli.main(
        [
            "--rig-dir",
            str(rig_dir),
            "telemetry",
            "bundle",
            "--verify-manifest",
            str(manifest_path),
            "--output",
            str(verify_out),
            "--json",
        ]
    )
    captured = capsys.readouterr()

    assert rc == 0
    assert captured.err == ""
    assert parent_marker not in captured.out
    assert verify_out.is_file()

    res = json.loads(captured.out)
    assert json.loads(verify_out.read_text(encoding="utf-8")) == res
    assert res["ok"] is True
    assert res["verified"] is True
    assert res["bundle_sha256_match"] is True
    assert res["audit_merkle_root_match"] is True
    assert res["error"] is None
    assert _collect_keys(res).isdisjoint(_FORBIDDEN_VERIFY_KEYS)


def test_verify_manifest_minimal_three_field_uppercase_digests(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Minimal 3-field manifest with uppercase SHA-256 hex digests verifies with rc == 0."""
    rig_dir = tmp_path / ".stigmerig"
    db = _init_enterprise_rig(rig_dir)
    db.log_audit("TSK-1", "verify_step", "agent-1", "ok", payload="entry")
    manifest = _emit_manifest(rig_dir, capsys)

    minimal_manifest = {
        "manifest_type": "stigmerig.governance.bundle.manifest.v1",
        "bundle_sha256": str(manifest["bundle_sha256"]).upper(),
        "audit_merkle_root": str(manifest["audit_merkle_root"]).upper(),
    }
    minimal_path = tmp_path / "minimal_manifest.json"
    minimal_path.write_text(json.dumps(minimal_manifest), encoding="utf-8")

    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(minimal_path), "--json"])
    captured = capsys.readouterr()

    assert rc == 0
    assert captured.err == ""
    res = json.loads(captured.out)
    assert res["ok"] is True
    assert res["verified"] is True
    assert res["bundle_sha256_match"] is True
    assert res["audit_merkle_root_match"] is True
    assert res["error"] is None


def test_verify_manifest_tamper_detection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Tampered manifest digests, mutated rig.json, and appended audit entries fail with exact errors."""
    rig_dir = tmp_path / ".stigmerig"
    db = _init_enterprise_rig(rig_dir)
    db.log_audit("TSK-1", "verify_step", "agent-1", "ok", payload="initial")
    manifest = _emit_manifest(rig_dir, capsys)

    assert _classify_manifest_mismatch(False, True) == "bundle_sha256_mismatch"
    assert _classify_manifest_mismatch(True, False) == "audit_merkle_root_mismatch"
    assert _classify_manifest_mismatch(False, False) == "bundle_sha256_and_merkle_root_mismatch"

    # 1. Flip 1 hex char in bundle_sha256
    bad_sha = dict(manifest)
    bad_sha["bundle_sha256"] = _flip_hex_char(manifest["bundle_sha256"])
    bad_sha_path = tmp_path / "bad_sha.json"
    bad_sha_path.write_text(json.dumps(bad_sha), encoding="utf-8")
    rc_sha = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(bad_sha_path), "--json"])
    res_sha = json.loads(capsys.readouterr().out)
    assert rc_sha == 1
    assert res_sha["verified"] is False
    assert res_sha["bundle_sha256_match"] is False
    assert res_sha["audit_merkle_root_match"] is True
    assert res_sha["error"] == "bundle_sha256_mismatch"

    # 2. Flip 1 hex char in audit_merkle_root
    bad_root = dict(manifest)
    bad_root["audit_merkle_root"] = _flip_hex_char(manifest["audit_merkle_root"])
    bad_root_path = tmp_path / "bad_root.json"
    bad_root_path.write_text(json.dumps(bad_root), encoding="utf-8")
    rc_root = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(bad_root_path), "--json"])
    res_root = json.loads(capsys.readouterr().out)
    assert rc_root == 1
    assert res_root["verified"] is False
    assert res_root["bundle_sha256_match"] is True
    assert res_root["audit_merkle_root_match"] is False
    assert res_root["error"] == "audit_merkle_root_mismatch"

    # 3. Flip both digests
    bad_both = dict(manifest)
    bad_both["bundle_sha256"] = _flip_hex_char(manifest["bundle_sha256"])
    bad_both["audit_merkle_root"] = _flip_hex_char(manifest["audit_merkle_root"])
    bad_both_path = tmp_path / "bad_both.json"
    bad_both_path.write_text(json.dumps(bad_both), encoding="utf-8")
    rc_both = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(bad_both_path), "--json"])
    res_both = json.loads(capsys.readouterr().out)
    assert rc_both == 1
    assert res_both["verified"] is False
    assert res_both["bundle_sha256_match"] is False
    assert res_both["audit_merkle_root_match"] is False
    assert res_both["error"] == "bundle_sha256_and_merkle_root_mismatch"

    # 4. Mutate rig.json after manifest emission -> bundle SHA mismatch
    valid_path = tmp_path / "valid_manifest.json"
    valid_path.write_text(json.dumps(manifest), encoding="utf-8")
    rig_cfg_path = rig_dir / "rig.json"
    orig_rig_text = rig_cfg_path.read_text(encoding="utf-8")
    mutated_cfg = json.loads(orig_rig_text)
    mutated_cfg.pop("budgets", None)
    rig_cfg_path.write_text(json.dumps(mutated_cfg, indent=2), encoding="utf-8")

    rc_rig = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(valid_path), "--json"])
    res_rig = json.loads(capsys.readouterr().out)
    assert rc_rig == 1
    assert res_rig["verified"] is False
    assert res_rig["bundle_sha256_match"] is False
    assert res_rig["error"] == "bundle_sha256_mismatch"

    # 5. Restore rig.json, verify fresh manifest, then append audit entry -> rc == 1, verified is False
    rig_cfg_path.write_text(orig_rig_text, encoding="utf-8")
    db.log_audit("TSK-2", "append_after_manifest", "agent-1", "ok", payload="new-entry")
    rc_audit = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(valid_path), "--json"])
    res_audit = json.loads(capsys.readouterr().out)
    assert rc_audit == 1
    assert res_audit["verified"] is False
    assert res_audit["audit_merkle_root_match"] is False
    assert res_audit["error"] == "bundle_sha256_and_merkle_root_mismatch"


@pytest.mark.parametrize(
    ("case_name", "mutator"),
    [
        ("wrong_manifest_type", lambda m, c: m.__setitem__("manifest_type", f"wrong.type.{c}")),
        ("missing_manifest_type", lambda m, c: (m.pop("manifest_type", None), m.__setitem__("note", c))),
        ("missing_bundle_sha256", lambda m, c: (m.pop("bundle_sha256", None), m.__setitem__("note", c))),
        ("missing_audit_merkle_root", lambda m, c: (m.pop("audit_merkle_root", None), m.__setitem__("note", c))),
        ("short_bundle_sha256", lambda m, c: m.__setitem__("bundle_sha256", ("a" * 32) + c)),
        ("non_hex_audit_merkle_root", lambda m, c: m.__setitem__("audit_merkle_root", ("g" * 64) + c)),
        ("schema_version_2", lambda m, c: (m.__setitem__("schema_version", 2), m.__setitem__("note", c))),
        ("schema_version_bool_true", lambda m, c: (m.__setitem__("schema_version", True), m.__setitem__("note", c))),
        ("wrong_bundle_type", lambda m, c: m.__setitem__("bundle_type", f"wrong.bundle.{c}")),
    ],
)
def test_verify_manifest_schema_validation_fail_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    case_name: str,
    mutator: Any,
) -> None:
    """Invalid manifest schemas fail closed with invalid_manifest_schema and zero canary echo."""
    assert validate_bundle_manifest_schema([]) == "invalid_manifest_schema"
    assert validate_bundle_manifest_schema("not-a-dict") == "invalid_manifest_schema"

    rig_dir = tmp_path / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    manifest = _emit_manifest(rig_dir, capsys)

    canary = f"CANARY_SCHEMA_{case_name.upper()}_9988"
    bad_manifest = dict(manifest)
    mutator(bad_manifest, canary)
    assert validate_bundle_manifest_schema(bad_manifest) == "invalid_manifest_schema"

    bad_path = tmp_path / f"{case_name}.json"
    bad_path.write_text(json.dumps(bad_manifest), encoding="utf-8")

    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(bad_path), "--json"])
    captured = capsys.readouterr()

    assert rc == 1
    assert canary not in captured.out
    assert canary not in captured.err
    res = json.loads(captured.out)
    assert res["ok"] is False
    assert res["verified"] is False
    assert res["error"] == "invalid_manifest_schema"


def test_verify_manifest_safe_json_loader_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Safe JSON loader blocks traversal, hidden dirs, control chars, >1MB, bad JSON, and symlinks with zero canary echo."""
    rig_dir = tmp_path / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    valid_manifest = _emit_manifest(rig_dir, capsys)

    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)

    # Prepare bad files with unique canary strings
    escape_canary = "CANARY_ESCAPE_101"
    (tmp_path / "escape.json").write_text(json.dumps({"secret": escape_canary}), encoding="utf-8")

    git_canary = "CANARY_GIT_102"
    (work / ".git").mkdir()
    (work / ".git" / "m.json").write_text(json.dumps({"secret": git_canary}), encoding="utf-8")

    env_canary = "CANARY_ENV_103"
    (work / ".env.local").write_text(json.dumps({"secret": env_canary}), encoding="utf-8")

    malformed_canary = "CANARY_MALFORMED_104"
    malformed_path = work / "malformed.json"
    malformed_path.write_text(f'{{"broken": "{malformed_canary}"', encoding="utf-8")

    list_canary = "CANARY_LIST_105"
    list_path = work / "list.json"
    list_path.write_text(json.dumps([list_canary]), encoding="utf-8")

    oversized_canary = "CANARY_OVERSIZED_106"
    oversized_path = work / "oversized.json"
    oversized_path.write_text('{"blob": "' + oversized_canary + ("A" * 1_048_600) + '"}', encoding="utf-8")
    assert oversized_path.stat().st_size > 1_048_576

    missing_canary = "CANARY_MISSING_107"
    missing_path = work / f"missing_{missing_canary}.json"

    ctrl_canary = "CANARY_CTRL_108"
    ctrl_arg = f"bad\x07{ctrl_canary}.json"

    # Direct helper checks
    assert cli_dispatch._load_safe_json_object("", noun="manifest") == (None, "invalid_manifest_path")
    assert cli_dispatch._load_safe_json_object("   ", noun="manifest") == (None, "invalid_manifest_path")
    assert cli_dispatch._load_safe_json_object(ctrl_arg, noun="manifest") == (None, "invalid_manifest_path")
    assert cli_dispatch._validate_safe_json_path("../escape.json", noun="manifest") == (None, "manifest_path_blocked")
    assert cli_dispatch._validate_safe_json_path(".git/m.json", noun="manifest") == (None, "manifest_path_blocked")
    assert cli_dispatch._validate_safe_json_path(".env.local", noun="manifest") == (None, "manifest_path_blocked")

    # Control char in --verify-manifest is rejected before dispatch with rc == 1 and zero canary echo
    rc_ctrl = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", ctrl_arg, "--json"])
    cap_ctrl = capsys.readouterr()
    assert rc_ctrl == 1
    assert cap_ctrl.out == ""
    assert "control" in cap_ctrl.err.lower()
    assert ctrl_canary not in cap_ctrl.out
    assert ctrl_canary not in cap_ctrl.err

    cases = [
        ("", None, "invalid_manifest_path"),
        ("   ", None, "invalid_manifest_path"),
        ("../escape.json", escape_canary, "manifest_path_blocked"),
        (".git/m.json", git_canary, "manifest_path_blocked"),
        (".env.local", env_canary, "manifest_path_blocked"),
        (str(missing_path), missing_canary, "manifest_missing_or_unreadable"),
        (str(malformed_path), malformed_canary, "invalid_manifest_json"),
        (str(list_path), list_canary, "invalid_manifest_json"),
        (str(oversized_path), oversized_canary, "manifest_file_too_large"),
    ]
    for manifest_arg, canary, expected_err in cases:
        rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", manifest_arg, "--json"])
        captured = capsys.readouterr()
        assert rc == 1
        res = json.loads(captured.out)
        assert res["ok"] is False
        assert res["verified"] is False
        assert res["error"] == expected_err
        if canary is not None:
            assert canary not in captured.out
            assert canary not in captured.err

    # Symlinked manifest: real symlink if OS allows, plus monkeypatched _is_link_or_junction guard
    sym_canary = "CANARY_SYMLINK_109"
    target_manifest = work / "target_manifest.json"
    target_payload = dict(valid_manifest)
    target_payload["note"] = sym_canary
    target_manifest.write_text(json.dumps(target_payload), encoding="utf-8")

    sym_manifest = work / "sym_manifest.json"
    try:
        sym_manifest.symlink_to(target_manifest)
        rc_real_sym = cli.main(
            ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(sym_manifest), "--json"]
        )
        cap_real_sym = capsys.readouterr()
        assert rc_real_sym == 1
        assert sym_canary not in cap_real_sym.out
        assert sym_canary not in cap_real_sym.err
        assert json.loads(cap_real_sym.out)["error"] == "manifest_symlink_blocked"
    except OSError:
        pass

    monkeypatch.setattr(db_mod, "_is_link_or_junction", lambda p: Path(p).name == "target_manifest.json")
    rc_sym = cli.main(
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(target_manifest), "--json"]
    )
    cap_sym = capsys.readouterr()
    assert rc_sym == 1
    assert sym_canary not in cap_sym.out
    assert sym_canary not in cap_sym.err
    res_sym = json.loads(cap_sym.out)
    assert res_sym["ok"] is False
    assert res_sym["verified"] is False
    assert res_sym["error"] == "manifest_symlink_blocked"


def test_verify_manifest_blocks_sentinel_and_symlinked_rig_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Sentinel DO_NOT_READ_UNLESS_REQUESTED.md and symlinked rig_dir fail closed with rc == 1 and 'blocked' in stderr."""
    rig_dir = tmp_path / "vault" / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    manifest = _emit_manifest(rig_dir, capsys)
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    # 1. Sentinel file inside rig_dir
    sentinel = rig_dir / "DO_NOT_READ_UNLESS_REQUESTED.md"
    sentinel.write_text("restricted\n", encoding="utf-8")
    capsys.readouterr()

    rc_sentinel = cli.main(
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(manifest_path), "--json"]
    )
    cap_sentinel = capsys.readouterr()
    assert rc_sentinel == 1
    assert cap_sentinel.out == ""
    assert "blocked" in cap_sentinel.err.lower()

    # Remove sentinel and check symlinked rig_dir (real symlink if OS permits + deterministic monkeypatch)
    sentinel.unlink()
    link_rig = tmp_path / "link_rig"
    try:
        os.symlink(rig_dir, link_rig, target_is_directory=True)
        rc_real_link = cli.main(
            ["--rig-dir", str(link_rig), "telemetry", "bundle", "--verify-manifest", str(manifest_path), "--json"]
        )
        cap_real_link = capsys.readouterr()
        assert rc_real_link == 1
        assert cap_real_link.out == ""
        assert any(tok in cap_real_link.err.lower() for tok in ("blocked", "refusing symlink"))
    except OSError:
        pass

    monkeypatch.setattr(ui_actions, "_is_link_or_junction", lambda p: Path(p) == rig_dir)
    rc_link = cli.main(
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(manifest_path), "--json"]
    )
    cap_link = capsys.readouterr()
    assert rc_link == 1
    assert cap_link.out == ""
    assert "blocked" in cap_link.err.lower()

    with pytest.raises(PermissionError, match="blocked"):
        verify_governance_bundle_manifest(rig_dir, manifest)


def test_verify_manifest_rejects_conflicting_manifest_flag(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Combining --verify-manifest with --manifest exits 1 with 'Cannot combine' on stderr."""
    rig_dir = tmp_path / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    manifest_path = tmp_path / "m.json"
    manifest_path.write_text("{}", encoding="utf-8")
    capsys.readouterr()

    rc = cli.main(
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(manifest_path), "--manifest"]
    )
    captured = capsys.readouterr()
    assert rc == 1
    assert captured.out == ""
    assert "Cannot combine" in captured.err


@pytest.mark.parametrize(
    "argv",
    [
        ["telemetry", "bundle", "--verify-manifest", "m.json"],
        ["telemetry", "bundle", "--verify-manifest=m.json"],
        ["telemetry", "bundle", "--verify-manifest", "m.json", "--json"],
        ["telemetry", "bundle", "--manifest", "--verify-manifest", "m.json"],
    ],
)
def test_verify_manifest_fast_path_parser_parity(argv: list[str]) -> None:
    """try_fast_stateless_argv matches build_parser().parse_args for --verify-manifest variants."""
    parser = cli.build_parser()
    fast_ns = cli_dispatch.try_fast_stateless_argv(argv)
    slow_ns = parser.parse_args(argv)

    assert fast_ns is not None
    assert vars(fast_ns) == vars(slow_ns)


@pytest.mark.parametrize(
    "argv",
    [
        ["telemetry", "bundle", "--verify-manifest"],
        ["telemetry", "bundle", "--verify-manifest", "--json"],
    ],
)
def test_verify_manifest_fast_path_parser_fallback_is_none(argv: list[str]) -> None:
    """Missing --verify-manifest argument falls back to None so argparse reports usage error."""
    assert cli_dispatch.try_fast_stateless_argv(argv) is None
