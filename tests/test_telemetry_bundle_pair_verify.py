"""Hermetic unit tests for Cycle 17 Track A: offline `stigmerig telemetry bundle --verify-bundle <b> --verify-manifest <m>`."""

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
    build_governance_bundle,
    compute_bundle_content_sha256,
    verify_governance_bundle_pair,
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


def _emit_bundle_and_manifest(
    rig_dir: Path,
    bundle_path: Path,
    manifest_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Emit governance bundle and manifest via CLI `--output` and return parsed dicts."""
    capsys.readouterr()
    rc_b = cli.main(["--rig-dir", str(rig_dir), "telemetry", "bundle", "--output", str(bundle_path)])
    cap_b = capsys.readouterr()
    assert rc_b == 0
    assert cap_b.err == ""
    assert bundle_path.is_file()

    rc_m = cli.main(
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--manifest", "--output", str(manifest_path)]
    )
    cap_m = capsys.readouterr()
    assert rc_m == 0
    assert cap_m.err == ""
    assert manifest_path.is_file()

    return (
        json.loads(bundle_path.read_text(encoding="utf-8")),
        json.loads(manifest_path.read_text(encoding="utf-8")),
    )


@pytest.fixture(scope="module")
def sample_pair(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build one clean enterprise bundle + manifest pair once per module for fast hermetic reuse."""
    base_dir = tmp_path_factory.mktemp("pair_sample_rig")
    rig_dir = base_dir / ".stigmerig"
    db = _init_enterprise_rig(rig_dir)
    db.create_task("TSK-1", "Sample offline pair verification task")
    db.log_audit("TSK-1", "verify_step", "agent-1", "ok", payload="audit-entry-1")
    bundle = build_governance_bundle(rig_dir)
    manifest = cli_dispatch._build_bundle_manifest(bundle)
    return bundle, manifest


def test_verify_pair_round_trip_volatile_immunity_and_minimal_uppercase_manifest(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Round-trip pair verification survives volatile mutations, matches --output, forbids leaked keys, and accepts minimal uppercase manifest."""
    rig_dir = tmp_path / "rig_parent" / ".stigmerig"
    db = _init_enterprise_rig(rig_dir)
    db.create_task("TSK-1", "Round-trip pair verification task")
    db.log_audit("TSK-1", "verify_step", "agent-1", "ok", payload="audit-entry-1")

    bundle_path = tmp_path / "bundle.json"
    manifest_path = tmp_path / "manifest.json"
    bundle, manifest = _emit_bundle_and_manifest(rig_dir, bundle_path, manifest_path, capsys)

    # Mutate volatile fields excluded from content_sha256 in saved bundle.
    bundle["generated_at"] = "2099-01-01T00:00:00Z"
    bundle["doctor"]["elapsed_ms"] = 9999.99
    bundle_path.write_text(json.dumps(bundle, indent=2), encoding="utf-8")

    verify_out = tmp_path / "pair_verify_out.json"
    rc = cli.main(
        [
            "telemetry",
            "bundle",
            "--verify-bundle",
            str(bundle_path),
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
    assert verify_out.is_file()

    res = json.loads(captured.out)
    assert json.loads(verify_out.read_text(encoding="utf-8")) == res
    assert res["schema_version"] == 1
    assert res["verification_type"] == "stigmerig.governance.bundle.pair.verify.v1"
    assert res["bundle_type"] == "stigmerig.governance.bundle.v1"
    assert res["manifest_type"] == "stigmerig.governance.bundle.manifest.v1"
    assert res["ok"] is True
    assert res["verified"] is True
    assert res["content_sha256_match"] is True
    assert res["bundle_sha256_match"] is True
    assert res["audit_merkle_root_match"] is True
    assert res["expected_bundle_sha256"] == manifest["bundle_sha256"].lower()
    assert res["bundle_content_sha256"] == bundle["content_sha256"].lower()
    assert res["computed_content_sha256"] == bundle["content_sha256"].lower()
    assert res["expected_audit_merkle_root"] == manifest["audit_merkle_root"].lower()
    assert res["bundle_audit_merkle_root"] == bundle["audit"]["merkle_root"].lower()
    assert res["bundle_ok"] is True
    assert res["bundle_degraded"] is False
    assert res["error"] is None
    assert _collect_keys(res).isdisjoint(_FORBIDDEN_VERIFY_KEYS)

    # Minimal 3-field manifest with uppercase hex digests.
    minimal_manifest = {
        "manifest_type": "stigmerig.governance.bundle.manifest.v1",
        "bundle_sha256": str(manifest["bundle_sha256"]).upper(),
        "audit_merkle_root": str(manifest["audit_merkle_root"]).upper(),
    }
    minimal_manifest_path = tmp_path / "minimal_manifest.json"
    minimal_manifest_path.write_text(json.dumps(minimal_manifest), encoding="utf-8")

    rc_min = cli.main(
        [
            "telemetry",
            "bundle",
            "--verify-bundle",
            str(bundle_path),
            "--verify-manifest",
            str(minimal_manifest_path),
            "--json",
        ]
    )
    cap_min = capsys.readouterr()
    assert rc_min == 0
    assert cap_min.err == ""
    res_min = json.loads(cap_min.out)
    assert res_min["ok"] is True
    assert res_min["verified"] is True
    assert res_min["content_sha256_match"] is True
    assert res_min["bundle_sha256_match"] is True
    assert res_min["audit_merkle_root_match"] is True
    assert res_min["expected_bundle_sha256"] == manifest["bundle_sha256"].lower()
    assert res_min["expected_audit_merkle_root"] == manifest["audit_merkle_root"].lower()
    assert res_min["error"] is None
    assert _collect_keys(res_min).isdisjoint(_FORBIDDEN_VERIFY_KEYS)


def test_verify_pair_true_offline_stateless_and_sentinel_immunity(
    sample_pair: tuple[dict[str, Any], dict[str, Any]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Pair verification is stateless (no .stigmerig, StigmeRigDB forbidden) and ignores cwd/.stigmerig sentinel."""
    bundle, manifest = sample_pair
    fresh_cwd = tmp_path / "fresh_offline"
    fresh_cwd.mkdir()
    bundle_path = fresh_cwd / "saved_bundle.json"
    manifest_path = fresh_cwd / "saved_manifest.json"
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    monkeypatch.chdir(fresh_cwd)

    def _forbid_db(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("StigmeRigDB must not be instantiated during offline pair verification")

    monkeypatch.setattr(cli, "StigmeRigDB", _forbid_db)
    monkeypatch.setattr(db_mod, "StigmeRigDB", _forbid_db)

    rc_no_rig = cli.main(
        [
            "telemetry",
            "bundle",
            "--verify-bundle",
            str(bundle_path),
            "--verify-manifest",
            str(manifest_path),
            "--json",
        ]
    )
    cap_no_rig = capsys.readouterr()
    assert rc_no_rig == 0
    assert cap_no_rig.err == ""
    assert json.loads(cap_no_rig.out)["verified"] is True

    sentinel_rig = fresh_cwd / ".stigmerig"
    sentinel_rig.mkdir()
    (sentinel_rig / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("restricted\n", encoding="utf-8")

    rc_sentinel = cli.main(
        [
            "telemetry",
            "bundle",
            "--verify-manifest",
            str(manifest_path),
            "--verify-bundle",
            str(bundle_path),
            "--json",
        ]
    )
    cap_sentinel = capsys.readouterr()
    assert rc_sentinel == 0
    assert cap_sentinel.err == ""
    assert json.loads(cap_sentinel.out)["verified"] is True


def test_verify_pair_untampered_degraded_bundle_and_matching_manifest(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Untampered degraded bundle + matching manifest verifies with rc == 0, bundle_ok=False, bundle_degraded=True."""
    degraded_bundle = _degraded_governance_bundle("OperationalError")
    degraded_manifest = cli_dispatch._build_bundle_manifest(degraded_bundle)

    b_path = tmp_path / "degraded_bundle.json"
    m_path = tmp_path / "degraded_manifest.json"
    b_path.write_text(json.dumps(degraded_bundle), encoding="utf-8")
    m_path.write_text(json.dumps(degraded_manifest), encoding="utf-8")

    rc = cli.main(
        [
            "telemetry",
            "bundle",
            "--verify-bundle",
            str(b_path),
            "--verify-manifest",
            str(m_path),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    res = json.loads(captured.out)
    assert res["ok"] is True
    assert res["verified"] is True
    assert res["content_sha256_match"] is True
    assert res["bundle_sha256_match"] is True
    assert res["audit_merkle_root_match"] is True
    assert res["bundle_ok"] is False
    assert res["bundle_degraded"] is True
    assert res["error"] is None


def test_verify_pair_tamper_and_mismatch_matrix(
    sample_pair: tuple[dict[str, Any], dict[str, Any]],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """All 5 pair tamper and mismatch matrix cases fail closed with rc == 1 and exact error codes."""
    base_bundle, base_manifest = sample_pair

    # 1. Forged bundle (body tampered even when content_sha256 matches manifest.bundle_sha256)
    forged_bundle = json.loads(json.dumps(base_bundle))
    forged_bundle["policy"]["status"] = "FORGED"
    assert forged_bundle["content_sha256"] == base_manifest["bundle_sha256"]

    # 2. Valid bundle + flipped manifest.bundle_sha256
    flipped_sha_manifest = dict(base_manifest)
    flipped_sha_manifest["bundle_sha256"] = _flip_hex_char(base_manifest["bundle_sha256"])

    # 3. Valid bundle + flipped manifest.audit_merkle_root
    flipped_root_manifest = dict(base_manifest)
    flipped_root_manifest["audit_merkle_root"] = _flip_hex_char(base_manifest["audit_merkle_root"])

    # 4. Valid bundle + both flipped
    flipped_both_manifest = dict(base_manifest)
    flipped_both_manifest["bundle_sha256"] = _flip_hex_char(base_manifest["bundle_sha256"])
    flipped_both_manifest["audit_merkle_root"] = _flip_hex_char(base_manifest["audit_merkle_root"])

    # 5. Valid minimal bundle omitting audit.merkle_root + valid manifest
    minimal_no_root_bundle: dict[str, Any] = {
        "schema_version": 1,
        "bundle_type": "stigmerig.governance.bundle.v1",
        "audit": {"entries": 0},
    }
    minimal_no_root_bundle["content_sha256"] = compute_bundle_content_sha256(minimal_no_root_bundle)
    minimal_no_root_manifest = {
        "manifest_type": "stigmerig.governance.bundle.manifest.v1",
        "bundle_sha256": minimal_no_root_bundle["content_sha256"],
        "audit_merkle_root": base_manifest["audit_merkle_root"],
    }

    cases = [
        ("forged_bundle", forged_bundle, base_manifest, False, False, False, "content_sha256_mismatch"),
        ("flipped_bundle_sha256", base_bundle, flipped_sha_manifest, True, False, True, "bundle_sha256_mismatch"),
        ("flipped_merkle_root", base_bundle, flipped_root_manifest, True, True, False, "audit_merkle_root_mismatch"),
        ("flipped_both", base_bundle, flipped_both_manifest, True, False, False, "bundle_sha256_and_merkle_root_mismatch"),
        ("minimal_omitting_merkle_root", minimal_no_root_bundle, minimal_no_root_manifest, True, True, False, "audit_merkle_root_mismatch"),
    ]

    for name, b_obj, m_obj, exp_content_ok, exp_sha_ok, exp_root_ok, exp_err in cases:
        b_path = tmp_path / f"{name}_bundle.json"
        m_path = tmp_path / f"{name}_manifest.json"
        b_path.write_text(json.dumps(b_obj), encoding="utf-8")
        m_path.write_text(json.dumps(m_obj), encoding="utf-8")

        rc = cli.main(
            [
                "telemetry",
                "bundle",
                "--verify-bundle",
                str(b_path),
                "--verify-manifest",
                str(m_path),
                "--json",
            ]
        )
        captured = capsys.readouterr()
        assert rc == 1
        assert captured.err == ""
        res = json.loads(captured.out)
        assert res["ok"] is False
        assert res["verified"] is False
        assert res["content_sha256_match"] is exp_content_ok
        assert res["bundle_sha256_match"] is exp_sha_ok
        assert res["audit_merkle_root_match"] is exp_root_ok
        assert res["error"] == exp_err
        assert _collect_keys(res).isdisjoint(_FORBIDDEN_VERIFY_KEYS)


@pytest.mark.parametrize(
    ("case_name", "target", "mutator", "expected_err", "expected_content_match"),
    [
        (
            "bundle_wrong_type",
            "bundle",
            lambda b, c: b.__setitem__("bundle_type", f"wrong.bundle.{c}"),
            "invalid_bundle_schema",
            False,
        ),
        (
            "bundle_missing_sha",
            "bundle",
            lambda b, c: (b.pop("content_sha256", None), b.__setitem__("note", c)),
            "invalid_bundle_schema",
            False,
        ),
        (
            "bundle_contains_manifest_type",
            "bundle",
            lambda b, c: b.__setitem__("manifest_type", f"stigmerig.governance.bundle.manifest.v1.{c}"),
            "invalid_bundle_schema",
            False,
        ),
        (
            "bundle_non_dict_audit",
            "bundle",
            lambda b, c: b.__setitem__("audit", c),
            "invalid_bundle_schema",
            False,
        ),
        (
            "manifest_wrong_type",
            "manifest",
            lambda m, c: m.__setitem__("manifest_type", f"wrong.manifest.{c}"),
            "invalid_manifest_schema",
            True,
        ),
        (
            "manifest_missing_bundle_sha",
            "manifest",
            lambda m, c: (m.pop("bundle_sha256", None), m.__setitem__("note", c)),
            "invalid_manifest_schema",
            True,
        ),
        (
            "manifest_non_hex_root",
            "manifest",
            lambda m, c: m.__setitem__("audit_merkle_root", ("g" * 64) + c),
            "invalid_manifest_schema",
            True,
        ),
        (
            "manifest_schema_version_bool",
            "manifest",
            lambda m, c: (m.__setitem__("schema_version", True), m.__setitem__("note", c)),
            "invalid_manifest_schema",
            True,
        ),
    ],
)
def test_verify_pair_schema_guards_fail_closed_without_canary_echo(
    sample_pair: tuple[dict[str, Any], dict[str, Any]],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    case_name: str,
    target: str,
    mutator: Any,
    expected_err: str,
    expected_content_match: bool,
) -> None:
    """Invalid bundle or manifest schemas fail closed with zero canary echo."""
    base_bundle, base_manifest = sample_pair
    assert verify_governance_bundle_pair([], base_manifest)["error"] == "invalid_bundle_schema"
    assert verify_governance_bundle_pair(base_bundle, [])["error"] == "invalid_manifest_schema"

    canary = f"CANARY_PAIR_SCHEMA_{case_name.upper()}_8112"
    b_obj = json.loads(json.dumps(base_bundle))
    m_obj = json.loads(json.dumps(base_manifest))
    if target == "bundle":
        mutator(b_obj, canary)
    else:
        mutator(m_obj, canary)

    b_path = tmp_path / f"{case_name}_b.json"
    m_path = tmp_path / f"{case_name}_m.json"
    b_path.write_text(json.dumps(b_obj), encoding="utf-8")
    m_path.write_text(json.dumps(m_obj), encoding="utf-8")

    rc = cli.main(
        [
            "telemetry",
            "bundle",
            "--verify-bundle",
            str(b_path),
            "--verify-manifest",
            str(m_path),
            "--json",
        ]
    )
    captured = capsys.readouterr()

    assert rc == 1
    assert captured.err == ""
    assert canary not in captured.out
    assert canary not in captured.err
    res = json.loads(captured.out)
    assert res["ok"] is False
    assert res["verified"] is False
    assert res["content_sha256_match"] is expected_content_match
    assert res["error"] == expected_err


def test_verify_pair_safe_json_loader_guards_both_flags(
    sample_pair: tuple[dict[str, Any], dict[str, Any]],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Safe JSON loader guards block invalid paths, traversal, hidden dirs, >1MB, bad JSON, and symlinks on both flags with zero canary echo."""
    base_bundle, base_manifest = sample_pair

    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)

    valid_bundle_path = work / "valid_bundle.json"
    valid_manifest_path = work / "valid_manifest.json"
    valid_bundle_path.write_text(json.dumps(base_bundle), encoding="utf-8")
    valid_manifest_path.write_text(json.dumps(base_manifest), encoding="utf-8")

    escape_canary = "CANARY_PAIR_ESCAPE_301"
    (tmp_path / "escape.json").write_text(json.dumps({"secret": escape_canary}), encoding="utf-8")

    git_canary = "CANARY_PAIR_GIT_302"
    (work / ".git").mkdir()
    (work / ".git" / "x.json").write_text(json.dumps({"secret": git_canary}), encoding="utf-8")

    env_canary = "CANARY_PAIR_ENV_303"
    (work / ".env.local").write_text(json.dumps({"secret": env_canary}), encoding="utf-8")

    malformed_canary = "CANARY_PAIR_MALFORMED_304"
    malformed_path = work / "malformed.json"
    malformed_path.write_text(f'{{"broken": "{malformed_canary}"', encoding="utf-8")

    list_canary = "CANARY_PAIR_LIST_305"
    list_path = work / "list.json"
    list_path.write_text(json.dumps([list_canary]), encoding="utf-8")

    oversized_canary = "CANARY_PAIR_OVERSIZED_306"
    oversized_path = work / "oversized.json"
    oversized_path.write_text('{"blob": "' + oversized_canary + ("A" * 1_048_600) + '"}', encoding="utf-8")
    assert oversized_path.stat().st_size > 1_048_576

    missing_canary = "CANARY_PAIR_MISSING_307"
    missing_path = work / f"missing_{missing_canary}.json"

    ctrl_bundle_canary = "CANARY_PAIR_CTRL_B_308"
    ctrl_manifest_canary = "CANARY_PAIR_CTRL_M_309"
    for ctrl_args, canary in (
        (["--verify-bundle", f"bad\x07{ctrl_bundle_canary}.json", "--verify-manifest", str(valid_manifest_path)], ctrl_bundle_canary),
        (["--verify-bundle", str(valid_bundle_path), "--verify-manifest", f"bad\x07{ctrl_manifest_canary}.json"], ctrl_manifest_canary),
    ):
        rc_ctrl = cli.main(["telemetry", "bundle", *ctrl_args, "--json"])
        cap_ctrl = capsys.readouterr()
        assert rc_ctrl == 1
        assert cap_ctrl.out == ""
        assert "control" in cap_ctrl.err.lower()
        assert canary not in cap_ctrl.out
        assert canary not in cap_ctrl.err

    for noun in ("bundle", "manifest"):
        cases = [
            ("", None, f"invalid_{noun}_path"),
            ("   ", None, f"invalid_{noun}_path"),
            ("../escape.json", escape_canary, f"{noun}_path_blocked"),
            (".git/x.json", git_canary, f"{noun}_path_blocked"),
            (".env.local", env_canary, f"{noun}_path_blocked"),
            (str(missing_path), missing_canary, f"{noun}_missing_or_unreadable"),
            (str(malformed_path), malformed_canary, f"invalid_{noun}_json"),
            (str(list_path), list_canary, f"invalid_{noun}_json"),
            (str(oversized_path), oversized_canary, f"{noun}_file_too_large"),
        ]
        for bad_arg, canary, expected_err in cases:
            if noun == "bundle":
                b_arg, m_arg = bad_arg, str(valid_manifest_path)
            else:
                b_arg, m_arg = str(valid_bundle_path), bad_arg

            rc = cli.main(["telemetry", "bundle", "--verify-bundle", b_arg, "--verify-manifest", m_arg, "--json"])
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

    # Symlink guards for both --verify-bundle and --verify-manifest
    sym_bundle_canary = "CANARY_PAIR_SYM_B_310"
    target_bundle = work / "target_bundle.json"
    b_payload = json.loads(json.dumps(base_bundle))
    b_payload["note"] = sym_bundle_canary
    target_bundle.write_text(json.dumps(b_payload), encoding="utf-8")

    sym_manifest_canary = "CANARY_PAIR_SYM_M_311"
    target_manifest = work / "target_manifest.json"
    m_payload = dict(base_manifest)
    m_payload["note"] = sym_manifest_canary
    target_manifest.write_text(json.dumps(m_payload), encoding="utf-8")

    sym_bundle = work / "sym_bundle.json"
    sym_manifest = work / "sym_manifest.json"
    try:
        sym_bundle.symlink_to(target_bundle)
        rc_sb = cli.main(["telemetry", "bundle", "--verify-bundle", str(sym_bundle), "--verify-manifest", str(valid_manifest_path), "--json"])
        cap_sb = capsys.readouterr()
        assert rc_sb == 1
        assert sym_bundle_canary not in cap_sb.out
        assert sym_bundle_canary not in cap_sb.err
        assert json.loads(cap_sb.out)["error"] == "bundle_symlink_blocked"

        sym_manifest.symlink_to(target_manifest)
        rc_sm = cli.main(["telemetry", "bundle", "--verify-bundle", str(valid_bundle_path), "--verify-manifest", str(sym_manifest), "--json"])
        cap_sm = capsys.readouterr()
        assert rc_sm == 1
        assert sym_manifest_canary not in cap_sm.out
        assert sym_manifest_canary not in cap_sm.err
        assert json.loads(cap_sm.out)["error"] == "manifest_symlink_blocked"
    except OSError:
        pass

    monkeypatch.setattr(db_mod, "_is_link_or_junction", lambda p: Path(p).name == "target_bundle.json")
    rc_msb = cli.main(["telemetry", "bundle", "--verify-bundle", str(target_bundle), "--verify-manifest", str(valid_manifest_path), "--json"])
    cap_msb = capsys.readouterr()
    assert rc_msb == 1
    assert sym_bundle_canary not in cap_msb.out
    assert sym_bundle_canary not in cap_msb.err
    assert json.loads(cap_msb.out)["error"] == "bundle_symlink_blocked"

    monkeypatch.setattr(db_mod, "_is_link_or_junction", lambda p: Path(p).name == "target_manifest.json")
    rc_msm = cli.main(["telemetry", "bundle", "--verify-bundle", str(valid_bundle_path), "--verify-manifest", str(target_manifest), "--json"])
    cap_msm = capsys.readouterr()
    assert rc_msm == 1
    assert sym_manifest_canary not in cap_msm.out
    assert sym_manifest_canary not in cap_msm.err
    assert json.loads(cap_msm.out)["error"] == "manifest_symlink_blocked"


def test_verify_pair_rejects_manifest_flag_conflict(
    sample_pair: tuple[dict[str, Any], dict[str, Any]],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Combining --verify-bundle + --verify-manifest + --manifest exits 1 with empty stdout and 'Cannot combine' on stderr."""
    bundle, manifest = sample_pair
    b_path = tmp_path / "b.json"
    m_path = tmp_path / "m.json"
    b_path.write_text(json.dumps(bundle), encoding="utf-8")
    m_path.write_text(json.dumps(manifest), encoding="utf-8")

    for argv in (
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--verify-manifest", str(m_path), "--manifest"],
        ["telemetry", "bundle", "--verify-manifest", str(m_path), "--verify-bundle", str(b_path), "--manifest"],
    ):
        rc = cli.main(argv)
        captured = capsys.readouterr()
        assert rc == 1
        assert captured.out == ""
        assert "Cannot combine" in captured.err


@pytest.mark.parametrize(
    "argv",
    [
        ["telemetry", "bundle", "--verify-bundle", "b.json", "--verify-manifest", "m.json"],
        ["telemetry", "bundle", "--verify-manifest", "m.json", "--verify-bundle", "b.json"],
        ["telemetry", "bundle", "--verify-bundle=b.json", "--verify-manifest=m.json"],
        ["telemetry", "bundle", "--verify-manifest=m.json", "--verify-bundle=b.json"],
        ["telemetry", "bundle", "--verify-bundle", "b.json", "--verify-manifest=m.json", "--json"],
        ["telemetry", "bundle", "--verify-manifest", "m.json", "--verify-bundle=b.json", "--output", "out.json", "--json"],
        ["telemetry", "bundle", "--verify-bundle=b.json", "--verify-manifest=m.json", "--output=out.json", "--json"],
        ["telemetry", "bundle", "--verify-bundle", "b.json", "--verify-manifest", "m.json", "--manifest"],
    ],
)
def test_verify_pair_fast_path_parser_parity(argv: list[str]) -> None:
    """try_fast_stateless_argv matches build_parser().parse_args for pair verification flag orders and '=' forms."""
    parser = cli.build_parser()
    fast_ns = cli_dispatch.try_fast_stateless_argv(argv)
    slow_ns = parser.parse_args(argv)

    assert fast_ns is not None
    assert vars(fast_ns) == vars(slow_ns)


@pytest.mark.parametrize(
    "argv",
    [
        ["telemetry", "bundle", "--verify-bundle", "b.json", "--verify-manifest"],
        ["telemetry", "bundle", "--verify-manifest", "m.json", "--verify-bundle"],
    ],
)
def test_verify_pair_fast_path_parser_fallback_is_none(argv: list[str]) -> None:
    """Missing flag argument in pair form falls back to None so argparse reports usage error."""
    assert cli_dispatch.try_fast_stateless_argv(argv) is None
