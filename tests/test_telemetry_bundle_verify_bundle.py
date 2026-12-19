"""Hermetic unit tests for Cycle 16 Track A: offline `stigmerig telemetry bundle --verify-bundle`."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, cli_dispatch, db as db_mod  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.ui_actions import (  # noqa: E402
    _degraded_governance_bundle,
    _validate_bundle_sections,
    compute_bundle_content_sha256,
    validate_governance_bundle_schema,
    verify_governance_bundle,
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
        "next_action",
        "next_tier_diff",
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


def _emit_bundle_file(rig_dir: Path, out_path: Path, capsys: pytest.CaptureFixture[str]) -> dict[str, Any]:
    """Emit a governance bundle via CLI `--output` and return the parsed bundle dict."""
    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--output", str(out_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    assert out_path.is_file()
    return json.loads(out_path.read_text(encoding="utf-8"))


def test_verify_bundle_round_trip_and_volatile_immunity(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Round-trip bundle verifies even after mutating volatile generated_at and doctor.elapsed_ms."""
    rig_dir = tmp_path / "rig_parent" / ".stigmerig"
    db = _init_enterprise_rig(rig_dir)
    db.create_task("TSK-1", "Sample offline bundle verification task")
    db.log_audit("TSK-1", "verify_step", "agent-1", "ok", payload="audit-entry-1")

    bundle_path = tmp_path / "bundle.json"
    bundle = _emit_bundle_file(rig_dir, bundle_path, capsys)

    # Mutate volatile fields excluded from content_sha256.
    bundle["generated_at"] = "2099-01-01T00:00:00Z"
    bundle["doctor"]["elapsed_ms"] = 9999.99
    bundle_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")

    verify_out = tmp_path / "verify_out.json"
    rc = cli.main(
        [
            "telemetry",
            "bundle",
            "--verify-bundle",
            str(bundle_path),
            "--output",
            str(verify_out),
            "--json",
        ]
    )
    captured = capsys.readouterr()

    assert rc == 0
    assert captured.err == ""
    assert verify_out.is_file()

    res = json.loads(captured.out)
    assert json.loads(verify_out.read_text(encoding="utf-8")) == res
    assert res["ok"] is True
    assert res["verified"] is True
    assert res["content_sha256_match"] is True
    assert res["expected_content_sha256"] == bundle["content_sha256"].lower()
    assert res["computed_content_sha256"] == bundle["content_sha256"].lower()
    assert res["audit_merkle_root"] == bundle["audit"]["merkle_root"].lower()
    assert res["bundle_ok"] is True
    assert res["bundle_degraded"] is False
    assert res["error"] is None
    assert _collect_keys(res).isdisjoint(_FORBIDDEN_VERIFY_KEYS)


def test_verify_bundle_true_offline_stateless_no_db_and_ignores_sentinel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--verify-bundle runs offline without StigmeRigDB and succeeds even with sentinel in cwd/.stigmerig."""
    rig_dir = tmp_path / "source_rig" / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    bundle_path = tmp_path / "saved_bundle.json"
    _emit_bundle_file(rig_dir, bundle_path, capsys)

    # Fresh working directory with no .stigmerig initially.
    fresh_cwd = tmp_path / "fresh_offline"
    fresh_cwd.mkdir()
    monkeypatch.chdir(fresh_cwd)

    def _forbid_db(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("StigmeRigDB must not be instantiated during offline --verify-bundle")

    monkeypatch.setattr(cli, "StigmeRigDB", _forbid_db)
    monkeypatch.setattr(db_mod, "StigmeRigDB", _forbid_db)

    rc_no_rig = cli.main(["telemetry", "bundle", "--verify-bundle", str(bundle_path), "--json"])
    cap_no_rig = capsys.readouterr()
    assert rc_no_rig == 0
    assert cap_no_rig.err == ""
    assert json.loads(cap_no_rig.out)["verified"] is True

    # Put sentinel DO_NOT_READ_UNLESS_REQUESTED.md in cwd/.stigmerig -> offline verify still succeeds.
    sentinel_rig = fresh_cwd / ".stigmerig"
    sentinel_rig.mkdir()
    (sentinel_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("restricted\n", encoding="utf-8")

    rc_sentinel = cli.main(["telemetry", "bundle", "--verify-bundle", str(bundle_path), "--json"])
    cap_sentinel = capsys.readouterr()
    assert rc_sentinel == 0
    assert cap_sentinel.err == ""
    assert json.loads(cap_sentinel.out)["verified"] is True


def test_verify_bundle_minimal_uppercase_and_degraded_bundles(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Minimal bundle (omitting audit.merkle_root, uppercase hex) and untampered degraded bundle verify."""
    minimal_bundle: dict[str, Any] = {
        "schema_version": 1,
        "bundle_type": "stigmerig.governance.bundle.v1",
        "audit": {"entries": 0},
    }
    minimal_bundle["content_sha256"] = compute_bundle_content_sha256(minimal_bundle).upper()
    minimal_path = tmp_path / "minimal_bundle.json"
    minimal_path.write_text(json.dumps(minimal_bundle), encoding="utf-8")

    rc_min = cli.main(["telemetry", "bundle", "--verify-bundle", str(minimal_path), "--json"])
    cap_min = capsys.readouterr()
    assert rc_min == 0
    assert cap_min.err == ""
    res_min = json.loads(cap_min.out)
    assert res_min["ok"] is True
    assert res_min["verified"] is True
    assert res_min["content_sha256_match"] is True
    assert res_min["audit_merkle_root"] is None
    assert res_min["bundle_ok"] is None
    assert res_min["bundle_degraded"] is None
    assert res_min["error"] is None

    degraded_bundle = _degraded_governance_bundle("OperationalError")
    degraded_path = tmp_path / "degraded_bundle.json"
    degraded_path.write_text(json.dumps(degraded_bundle), encoding="utf-8")

    rc_deg = cli.main(["telemetry", "bundle", "--verify-bundle", str(degraded_path), "--json"])
    cap_deg = capsys.readouterr()
    assert rc_deg == 0
    assert cap_deg.err == ""
    res_deg = json.loads(cap_deg.out)
    assert res_deg["ok"] is True
    assert res_deg["verified"] is True
    assert res_deg["content_sha256_match"] is True
    assert res_deg["bundle_ok"] is False
    assert res_deg["bundle_degraded"] is True
    assert res_deg["error"] is None


@pytest.mark.parametrize(
    ("case_name", "mutator"),
    [
        ("flip_content_sha256", lambda b: b.__setitem__("content_sha256", _flip_hex_char(b["content_sha256"]))),
        ("mutate_ok", lambda b: b.__setitem__("ok", not b["ok"])),
        ("mutate_policy_status", lambda b: b["policy"].__setitem__("status", "TAMPERED")),
        ("mutate_doctor_fail_count", lambda b: b["doctor"].__setitem__("fail_count", b["doctor"]["fail_count"] + 1)),
        (
            "mutate_audit_merkle_root",
            lambda b: b["audit"].__setitem__("merkle_root", _flip_hex_char(b["audit"]["merkle_root"])),
        ),
        ("mutate_nist_summary", lambda b: b["nist"]["summary"].__setitem__("met", b["nist"]["summary"]["met"] + 99)),
    ],
)
def test_verify_bundle_tamper_detection(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    case_name: str,
    mutator: Any,
) -> None:
    """Tampering with content_sha256 or protected fields fails with rc == 1 and content_sha256_mismatch."""
    rig_dir = tmp_path / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    base_path = tmp_path / "base_bundle.json"
    bundle = _emit_bundle_file(rig_dir, base_path, capsys)

    tampered = json.loads(json.dumps(bundle))
    mutator(tampered)
    tampered_path = tmp_path / f"{case_name}.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")

    rc = cli.main(["telemetry", "bundle", "--verify-bundle", str(tampered_path), "--json"])
    captured = capsys.readouterr()

    assert rc == 1
    assert captured.err == ""
    res = json.loads(captured.out)
    assert res["ok"] is False
    assert res["verified"] is False
    assert res["content_sha256_match"] is False
    assert res["error"] == "content_sha256_mismatch"


@pytest.mark.parametrize(
    ("case_name", "mutator"),
    [
        ("wrong_bundle_type", lambda b, c: b.__setitem__("bundle_type", f"wrong.bundle.{c}")),
        ("missing_bundle_type", lambda b, c: (b.pop("bundle_type", None), b.__setitem__("note", c))),
        (
            "manifest_json_present",
            lambda b, c: b.__setitem__("manifest_type", f"stigmerig.governance.bundle.manifest.v1.{c}"),
        ),
        ("schema_version_2", lambda b, c: (b.__setitem__("schema_version", 2), b.__setitem__("note", c))),
        ("schema_version_bool_true", lambda b, c: (b.__setitem__("schema_version", True), b.__setitem__("note", c))),
        ("missing_content_sha256", lambda b, c: (b.pop("content_sha256", None), b.__setitem__("note", c))),
        ("short_content_sha256", lambda b, c: b.__setitem__("content_sha256", ("a" * 32) + c)),
        ("non_hex_content_sha256", lambda b, c: b.__setitem__("content_sha256", ("g" * 64) + c)),
        ("non_bool_ok", lambda b, c: b.__setitem__("ok", f"true_{c}")),
        ("non_bool_degraded", lambda b, c: b.__setitem__("degraded", c)),
        ("non_dict_doctor", lambda b, c: b.__setitem__("doctor", [c])),
        ("non_dict_audit", lambda b, c: b.__setitem__("audit", c)),
        ("malformed_audit_merkle_root", lambda b, c: b["audit"].__setitem__("merkle_root", f"not_hex_{c}")),
    ],
)
def test_verify_bundle_schema_validation_fail_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    case_name: str,
    mutator: Any,
) -> None:
    """Invalid bundle schemas fail closed with invalid_bundle_schema and zero canary echo."""
    assert validate_governance_bundle_schema([]) == "invalid_bundle_schema"
    assert validate_governance_bundle_schema("not-a-dict") == "invalid_bundle_schema"
    assert _validate_bundle_sections({"ok": "yes"}) == "invalid_bundle_schema"
    assert verify_governance_bundle([])["error"] == "invalid_bundle_schema"

    rig_dir = tmp_path / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    base_path = tmp_path / "base_bundle.json"
    bundle = _emit_bundle_file(rig_dir, base_path, capsys)

    canary = f"CANARY_BUNDLE_SCHEMA_{case_name.upper()}_7733"
    bad_bundle = json.loads(json.dumps(bundle))
    mutator(bad_bundle, canary)
    assert validate_governance_bundle_schema(bad_bundle) == "invalid_bundle_schema"

    bad_path = tmp_path / f"{case_name}.json"
    bad_path.write_text(json.dumps(bad_bundle), encoding="utf-8")

    rc = cli.main(["telemetry", "bundle", "--verify-bundle", str(bad_path), "--json"])
    captured = capsys.readouterr()

    assert rc == 1
    assert captured.err == ""
    assert canary not in captured.out
    assert canary not in captured.err
    res = json.loads(captured.out)
    assert res["ok"] is False
    assert res["verified"] is False
    assert res["error"] == "invalid_bundle_schema"


def test_verify_bundle_safe_json_loader_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Safe JSON loader blocks blanks, control chars, traversal, hidden dirs, >1MB, bad JSON, and symlinks."""
    rig_dir = tmp_path / "rig_src" / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    valid_path = tmp_path / "valid_bundle.json"
    valid_bundle = _emit_bundle_file(rig_dir, valid_path, capsys)

    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)

    escape_canary = "CANARY_BUNDLE_ESCAPE_201"
    (tmp_path / "escape.json").write_text(json.dumps({"secret": escape_canary}), encoding="utf-8")

    git_canary = "CANARY_BUNDLE_GIT_202"
    (work / ".git").mkdir()
    (work / ".git" / "b.json").write_text(json.dumps({"secret": git_canary}), encoding="utf-8")

    env_canary = "CANARY_BUNDLE_ENV_203"
    (work / ".env.local").write_text(json.dumps({"secret": env_canary}), encoding="utf-8")

    malformed_canary = "CANARY_BUNDLE_MALFORMED_204"
    malformed_path = work / "malformed.json"
    malformed_path.write_text(f'{{"broken": "{malformed_canary}"', encoding="utf-8")

    list_canary = "CANARY_BUNDLE_LIST_205"
    list_path = work / "list.json"
    list_path.write_text(json.dumps([list_canary]), encoding="utf-8")

    oversized_canary = "CANARY_BUNDLE_OVERSIZED_206"
    oversized_path = work / "oversized.json"
    oversized_path.write_text('{"blob": "' + oversized_canary + ("A" * 1_048_600) + '"}', encoding="utf-8")
    assert oversized_path.stat().st_size > 1_048_576

    missing_canary = "CANARY_BUNDLE_MISSING_207"
    missing_path = work / f"missing_{missing_canary}.json"

    ctrl_canary = "CANARY_BUNDLE_CTRL_208"
    ctrl_arg = f"bad\x07{ctrl_canary}.json"

    rc_ctrl = cli.main(["telemetry", "bundle", "--verify-bundle", ctrl_arg, "--json"])
    cap_ctrl = capsys.readouterr()
    assert rc_ctrl == 1
    assert cap_ctrl.out == ""
    assert "control" in cap_ctrl.err.lower()
    assert ctrl_canary not in cap_ctrl.out
    assert ctrl_canary not in cap_ctrl.err

    cases = [
        ("", None, "invalid_bundle_path"),
        ("   ", None, "invalid_bundle_path"),
        ("../escape.json", escape_canary, "bundle_path_blocked"),
        (".git/b.json", git_canary, "bundle_path_blocked"),
        (".env.local", env_canary, "bundle_path_blocked"),
        (str(missing_path), missing_canary, "bundle_missing_or_unreadable"),
        (str(malformed_path), malformed_canary, "invalid_bundle_json"),
        (str(list_path), list_canary, "invalid_bundle_json"),
        (str(oversized_path), oversized_canary, "bundle_file_too_large"),
    ]
    for bundle_arg, canary, expected_err in cases:
        rc = cli.main(["telemetry", "bundle", "--verify-bundle", bundle_arg, "--json"])
        captured = capsys.readouterr()
        assert rc == 1
        assert captured.err == ""
        res = json.loads(captured.out)
        assert res["ok"] is False
        assert res["verified"] is False
        assert res["error"] == expected_err
        if canary is not None:
            assert canary not in captured.out
            assert canary not in captured.err

    sym_canary = "CANARY_BUNDLE_SYMLINK_209"
    target_bundle = work / "target_bundle.json"
    target_payload = json.loads(json.dumps(valid_bundle))
    target_payload["note"] = sym_canary
    target_bundle.write_text(json.dumps(target_payload), encoding="utf-8")

    sym_bundle = work / "sym_bundle.json"
    try:
        sym_bundle.symlink_to(target_bundle)
        rc_real_sym = cli.main(["telemetry", "bundle", "--verify-bundle", str(sym_bundle), "--json"])
        cap_real_sym = capsys.readouterr()
        assert rc_real_sym == 1
        assert sym_canary not in cap_real_sym.out
        assert sym_canary not in cap_real_sym.err
        assert json.loads(cap_real_sym.out)["error"] == "bundle_symlink_blocked"
    except OSError:
        pass

    monkeypatch.setattr(db_mod, "_is_link_or_junction", lambda p: Path(p).name == "target_bundle.json")
    rc_sym = cli.main(["telemetry", "bundle", "--verify-bundle", str(target_bundle), "--json"])
    cap_sym = capsys.readouterr()
    assert rc_sym == 1
    assert sym_canary not in cap_sym.out
    assert sym_canary not in cap_sym.err
    res_sym = json.loads(cap_sym.out)
    assert res_sym["ok"] is False
    assert res_sym["verified"] is False
    assert res_sym["error"] == "bundle_symlink_blocked"


def test_verify_bundle_flag_conflicts_and_output_preflight(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Flag conflicts and invalid --output targets fail pre-flight with rc == 1 and empty stdout."""
    rig_dir = tmp_path / ".stigmerig"
    _init_enterprise_rig(rig_dir)
    bundle_path = tmp_path / "b.json"
    _emit_bundle_file(rig_dir, bundle_path, capsys)
    manifest_path = tmp_path / "m.json"
    manifest_path.write_text("{}", encoding="utf-8")

    rc_mf = cli.main(
        ["telemetry", "bundle", "--verify-bundle", str(bundle_path), "--manifest"]
    )
    cap_mf = capsys.readouterr()
    assert rc_mf == 1
    assert cap_mf.out == ""
    assert "Cannot combine" in cap_mf.err

    rc_vm = cli.main(
        ["telemetry", "bundle", "--verify-bundle", str(bundle_path), "--verify-manifest", str(manifest_path), "--manifest"]
    )
    cap_vm = capsys.readouterr()
    assert rc_vm == 1
    assert cap_vm.out == ""
    assert "Cannot combine" in cap_vm.err

    # Pre-flight invalid --output inside active rig or with parent traversal
    monkeypatch.chdir(tmp_path)
    inside_rig_out = rig_dir / "verify_out.json"
    rc_in_rig = cli.main(
        [
            "--rig-dir",
            str(rig_dir),
            "telemetry",
            "bundle",
            "--verify-bundle",
            str(bundle_path),
            "--output",
            str(inside_rig_out),
            "--json",
        ]
    )
    cap_in_rig = capsys.readouterr()
    assert rc_in_rig == 1
    assert cap_in_rig.out == ""
    assert cap_in_rig.err != ""
    assert not inside_rig_out.exists()

    rc_in_default_rig = cli.main(
        [
            "telemetry",
            "bundle",
            "--verify-bundle",
            str(bundle_path),
            "--output",
            ".stigmerig/verify_out_default.json",
            "--json",
        ]
    )
    cap_in_default_rig = capsys.readouterr()
    assert rc_in_default_rig == 1
    assert cap_in_default_rig.out == ""
    assert cap_in_default_rig.err != ""
    assert not (rig_dir / "verify_out_default.json").exists()

    rc_trav = cli.main(
        [
            "telemetry",
            "bundle",
            "--verify-bundle",
            str(bundle_path),
            "--output",
            "../escaped_verify_out.json",
            "--json",
        ]
    )
    cap_trav = capsys.readouterr()
    assert rc_trav == 1
    assert cap_trav.out == ""
    assert cap_trav.err != ""


@pytest.mark.parametrize(
    "argv",
    [
        ["telemetry", "bundle", "--verify-bundle", "b.json"],
        ["telemetry", "bundle", "--verify-bundle=b.json"],
        ["telemetry", "bundle", "--verify-bundle", "b.json", "--json"],
        ["telemetry", "bundle", "--verify-bundle", "b.json", "--output", "out.json", "--json"],
        ["telemetry", "bundle", "--verify-bundle=b.json", "--output=out.json"],
        ["telemetry", "bundle", "--manifest", "--verify-bundle", "b.json"],
        ["telemetry", "bundle", "--verify-manifest", "m.json", "--verify-bundle", "b.json"],
    ],
)
def test_verify_bundle_fast_path_parser_parity(argv: list[str]) -> None:
    """try_fast_stateless_argv matches build_parser().parse_args for --verify-bundle variants."""
    parser = cli.build_parser()
    fast_ns = cli_dispatch.try_fast_stateless_argv(argv)
    slow_ns = parser.parse_args(argv)

    assert fast_ns is not None
    assert vars(fast_ns) == vars(slow_ns)


@pytest.mark.parametrize(
    "argv",
    [
        ["telemetry", "bundle", "--verify-bundle"],
        ["telemetry", "bundle", "--verify-bundle", "--json"],
    ],
)
def test_verify_bundle_fast_path_parser_fallback_is_none(argv: list[str]) -> None:
    """Missing --verify-bundle argument falls back to None so argparse reports usage error."""
    assert cli_dispatch.try_fast_stateless_argv(argv) is None


def test_verify_bundle_not_in_scalar_cli_fields() -> None:
    """verify_bundle must not be listed in cli._SCALAR_CLI_FIELDS so loader returns invalid_bundle_path."""
    assert "verify_bundle" not in cli._SCALAR_CLI_FIELDS
