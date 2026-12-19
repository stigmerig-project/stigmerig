"""Hermetic unit tests for Cycle 23 Track A: `--min-entries` on governance bundle verification."""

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
from stigmerig.db import StigmeRigDB, estimate_text_tokens  # noqa: E402
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402
from stigmerig.ui_actions import (  # noqa: E402
    _degraded_governance_bundle,
    build_governance_bundle,
    compute_bundle_content_sha256,
    verify_governance_bundle,
    verify_governance_bundle_manifest,
    verify_governance_bundle_pair,
)


def _init_enterprise_rig(rig_dir: Path) -> StigmeRigDB:
    """Initialize an enterprise-profile rig cleanly via CLI."""
    rc = cli.main(["--rig-dir", str(rig_dir), "init", "--profile", "enterprise"])
    assert rc == 0
    return StigmeRigDB(rig_dir=rig_dir)


def _flip_hex_char(digest: str) -> str:
    """Flip the leading hex character of a 64-char SHA-256 hex digest."""
    first = "0" if digest[0].lower() != "0" else "1"
    return first + digest[1:]


def _write_json(path: Path, payload: dict[str, Any]) -> Path:
    """Write JSON payload to path and return path."""
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def _setup_rig_pair(
    base_dir: Path, entry_count: int
) -> tuple[Path, Path, Path, dict[str, Any], dict[str, Any]]:
    """Initialize rig with entry_count audit logs and write bundle.json + manifest.json."""
    rig_dir = base_dir / ".stigmerig"
    db = _init_enterprise_rig(rig_dir)
    if entry_count > 0:
        db.create_task("TSK-1", "Min-entries governance verification task")
        for idx in range(entry_count - 1):
            db.log_audit("TSK-1", "verify_step", "agent-1", "ok", payload=f"entry-{idx}")
    bundle = build_governance_bundle(rig_dir)
    manifest = cli_dispatch._build_bundle_manifest(bundle)
    b_path = _write_json(base_dir / "bundle.json", bundle)
    m_path = _write_json(base_dir / "manifest.json", manifest)
    return rig_dir, b_path, m_path, bundle, manifest


def _run_cli_json(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, dict[str, Any]]:
    """Invoke cli.main, clear prior captures, assert clean stderr, and parse stdout JSON."""
    capsys.readouterr()
    rc = cli.main(argv)
    captured = capsys.readouterr()
    assert captured.err == ""
    return rc, json.loads(captured.out)


def _assert_floor_result(
    res: dict[str, Any], expected_ok: bool, floor: int, floor_ok: bool, err: str | None = None
) -> None:
    """Assert common floor fields on a verification response dict."""
    assert res["ok"] is expected_ok
    assert res["verified"] is expected_ok
    assert res["min_entries"] == floor
    assert res["min_entries_ok"] is floor_ok
    assert res["error"] == err


def test_omitted_min_entries_parity_and_minimal_three_field_manifest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Omitting --min-entries omits floor keys and still accepts minimal 3-field manifests."""
    rig_dir, b_path, _, bundle, manifest = _setup_rig_pair(tmp_path, entry_count=2)
    minimal_manifest = {
        "manifest_type": "stigmerig.governance.bundle.manifest.v1",
        "bundle_sha256": manifest["bundle_sha256"],
        "audit_merkle_root": manifest["audit_merkle_root"],
    }
    min_m_path = _write_json(tmp_path / "minimal_manifest.json", minimal_manifest)

    for res in (
        verify_governance_bundle(bundle),
        verify_governance_bundle_manifest(rig_dir, minimal_manifest),
        verify_governance_bundle_pair(bundle, minimal_manifest),
    ):
        assert res["verified"] is True
        assert "min_entries" not in res
        assert "min_entries_ok" not in res

    argvs = (
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--json"],
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(min_m_path), "--json"],
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--verify-manifest", str(min_m_path), "--json"],
    )
    for argv in argvs:
        rc, res = _run_cli_json(argv, capsys)
        assert rc == 0
        assert res["verified"] is True
        assert "min_entries" not in res
        assert "min_entries_ok" not in res


def test_build_bundle_manifest_includes_audit_entries(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """_build_bundle_manifest and CLI --manifest emit audit_entries matching live bundle.audit.entries."""
    for idx, count in enumerate((0, 3)):
        rig_dir, _, _, bundle, manifest = _setup_rig_pair(tmp_path / f"case_{idx}", entry_count=count)
        assert manifest["audit_entries"] == bundle["audit"]["entries"]
        assert manifest["audit_entries"] == count

        rc, cli_manifest = _run_cli_json(
            ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--manifest", "--json"], capsys
        )
        assert rc == 0
        assert cli_manifest["audit_entries"] == bundle["audit"]["entries"]


def test_min_entries_zero_boundary_passes_all_modes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """entries == 0 with --min-entries 0 passes across verify-bundle, verify-manifest, and pair mode."""
    rig_dir, b_path, m_path, bundle, _ = _setup_rig_pair(tmp_path, entry_count=0)
    assert bundle["audit"]["entries"] == 0

    argvs = (
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--min-entries", "0", "--json"],
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(m_path), "--min-entries", "0", "--json"],
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--verify-manifest", str(m_path), "--min-entries", "0", "--json"],
    )
    for argv in argvs:
        rc, res = _run_cli_json(argv, capsys)
        assert rc == 0
        _assert_floor_result(res, expected_ok=True, floor=0, floor_ok=True, err=None)


def test_min_entries_exact_match_and_exceeded_floor_all_modes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """entries == N passes --min-entries N (exit 0) and fails closed on --min-entries N+1 (exit 1)."""
    n = 3
    rig_dir, b_path, m_path, bundle, _ = _setup_rig_pair(tmp_path, entry_count=n)
    assert bundle["audit"]["entries"] == n

    modes = (
        ["telemetry", "bundle", "--verify-bundle", str(b_path)],
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(m_path)],
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--verify-manifest", str(m_path)],
    )
    for base_argv in modes:
        rc_ok, res_ok = _run_cli_json([*base_argv, "--min-entries", str(n), "--json"], capsys)
        assert rc_ok == 0
        _assert_floor_result(res_ok, expected_ok=True, floor=n, floor_ok=True, err=None)

        rc_fail, res_fail = _run_cli_json([*base_argv, "--min-entries", str(n + 1), "--json"], capsys)
        assert rc_fail == 1
        _assert_floor_result(
            res_fail, expected_ok=False, floor=n + 1, floor_ok=False, err="audit_entries_below_min_entries"
        )


@pytest.mark.parametrize("bad_entries", ["MISSING", True, -1, "5"])
def test_malformed_bundle_entries_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], bad_entries: Any
) -> None:
    """Bundle with missing, bool, negative, or string audit.entries fails closed on --min-entries."""
    _, _, _, bundle, _ = _setup_rig_pair(tmp_path, entry_count=2)
    mutated = json.loads(json.dumps(bundle))
    if bad_entries == "MISSING":
        mutated["audit"].pop("entries", None)
    else:
        mutated["audit"]["entries"] = bad_entries
    mutated["content_sha256"] = compute_bundle_content_sha256(mutated)
    b_path = _write_json(tmp_path / "bad_bundle.json", mutated)

    rc, res = _run_cli_json(
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--min-entries", "0", "--json"], capsys
    )
    assert rc == 1
    _assert_floor_result(
        res, expected_ok=False, floor=0, floor_ok=False, err="missing_or_invalid_audit_entries"
    )


@pytest.mark.parametrize("bad_entries", ["MISSING", True, -1, "5"])
def test_malformed_manifest_entries_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], bad_entries: Any
) -> None:
    """Legacy 3-field or malformed manifest.audit_entries fails closed under --min-entries."""
    rig_dir, b_path, _, _, manifest = _setup_rig_pair(tmp_path, entry_count=2)
    mutated = dict(manifest)
    if bad_entries == "MISSING":
        mutated.pop("audit_entries", None)
    else:
        mutated["audit_entries"] = bad_entries
    m_path = _write_json(tmp_path / "bad_manifest.json", mutated)

    for argv in (
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(m_path), "--min-entries", "0", "--json"],
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--verify-manifest", str(m_path), "--min-entries", "0", "--json"],
    ):
        rc, res = _run_cli_json(argv, capsys)
        assert rc == 1
        _assert_floor_result(
            res, expected_ok=False, floor=0, floor_ok=False, err="missing_or_invalid_audit_entries"
        )


def test_pair_mode_audit_entries_mismatch_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Pair mode fails closed with audit_entries_mismatch when bundle and manifest counts differ."""
    _, b_path, _, _, manifest = _setup_rig_pair(tmp_path, entry_count=3)
    mismatched = dict(manifest)
    mismatched["audit_entries"] = 2
    m_path = _write_json(tmp_path / "mismatch_manifest.json", mismatched)

    rc, res = _run_cli_json(
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--verify-manifest", str(m_path), "--min-entries", "1", "--json"],
        capsys,
    )
    assert rc == 1
    _assert_floor_result(res, expected_ok=False, floor=1, floor_ok=False, err="audit_entries_mismatch")


def test_degraded_bundle_min_entries_zero_and_one(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Degraded bundle (audit.entries == 0) passes --min-entries 0 and fails --min-entries 1."""
    degraded = _degraded_governance_bundle("OperationalError")
    manifest = cli_dispatch._build_bundle_manifest(degraded)
    b_path = _write_json(tmp_path / "degraded_bundle.json", degraded)
    m_path = _write_json(tmp_path / "degraded_manifest.json", manifest)

    for base_argv in (
        ["telemetry", "bundle", "--verify-bundle", str(b_path)],
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--verify-manifest", str(m_path)],
    ):
        rc_ok, res_ok = _run_cli_json([*base_argv, "--min-entries", "0", "--json"], capsys)
        assert rc_ok == 0
        assert res_ok["bundle_degraded"] is True
        _assert_floor_result(res_ok, expected_ok=True, floor=0, floor_ok=True, err=None)

        rc_fail, res_fail = _run_cli_json([*base_argv, "--min-entries", "1", "--json"], capsys)
        assert rc_fail == 1
        assert res_fail["bundle_degraded"] is True
        _assert_floor_result(
            res_fail, expected_ok=False, floor=1, floor_ok=False, err="audit_entries_below_min_entries"
        )


def test_cli_flag_rejection_and_argparse_exit_two(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Invalid --min-entries combinations/negatives exit 1 with empty stdout; non-int exits 2."""
    rig_dir, b_path, m_path, _, _ = _setup_rig_pair(tmp_path, entry_count=1)
    bad_argvs = (
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--min-entries", "1"],
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--manifest", "--min-entries", "1"],
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--min-entries", "-1"],
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--min-entries=-1"],
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(m_path), "--min-entries", "-1"],
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(m_path), "--min-entries=-1"],
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--verify-manifest", str(m_path), "--min-entries=-1"],
    )
    for argv in bad_argvs:
        capsys.readouterr()
        rc = cli.main(argv)
        captured = capsys.readouterr()
        assert rc == 1
        assert captured.out == ""
        assert captured.err != ""

    with pytest.raises(SystemExit) as exc_info:
        cli.main(["telemetry", "bundle", "--verify-bundle", str(b_path), "--min-entries", "abc"])
    assert exc_info.value.code == 2


@pytest.mark.parametrize("bad_floor", [True, False, -1])
def test_direct_helper_rejects_bool_and_negative_min_entries(
    tmp_path: Path, bad_floor: Any
) -> None:
    """Direct verification helpers raise ValueError for bool or negative min_entries."""
    rig_dir, _, _, bundle, manifest = _setup_rig_pair(tmp_path, entry_count=1)
    with pytest.raises(ValueError):
        verify_governance_bundle(bundle, min_entries=bad_floor)
    with pytest.raises(ValueError):
        verify_governance_bundle_manifest(rig_dir, manifest, min_entries=bad_floor)
    with pytest.raises(ValueError):
        verify_governance_bundle_pair(bundle, manifest, min_entries=bad_floor)


def test_stateless_and_sentinel_isolation_with_min_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Offline --verify-bundle and pair mode ignore cwd sentinel; --verify-manifest blocks sentinel."""
    rig_dir, b_path, m_path, _, _ = _setup_rig_pair(tmp_path / "src_rig", entry_count=2)
    fresh_cwd = tmp_path / "offline_cwd"
    sentinel_dir = fresh_cwd / ".stigmerig"
    sentinel_dir.mkdir(parents=True)
    canary = "CANARY_SENTINEL_" + "SECRET_PAYLOAD_9941"
    (sentinel_dir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text(f"{canary}\n", encoding="utf-8")
    monkeypatch.chdir(fresh_cwd)

    def _forbid_db(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("StigmeRigDB must not be instantiated in offline mode")

    with monkeypatch.context() as mp:
        mp.setattr(cli, "StigmeRigDB", _forbid_db)
        mp.setattr(db_mod, "StigmeRigDB", _forbid_db)

        for argv in (
            ["telemetry", "bundle", "--verify-bundle", str(b_path), "--min-entries", "2", "--json"],
            ["telemetry", "bundle", "--verify-bundle", str(b_path), "--verify-manifest", str(m_path), "--min-entries", "2", "--json"],
        ):
            rc, res = _run_cli_json(argv, capsys)
            assert rc == 0
            assert canary not in json.dumps(res)
            _assert_floor_result(res, expected_ok=True, floor=2, floor_ok=True, err=None)

    (rig_dir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text(f"{canary}\n", encoding="utf-8")
    capsys.readouterr()
    rc_blk = cli.main(
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(m_path), "--min-entries", "2", "--json"]
    )
    cap_blk = capsys.readouterr()
    assert rc_blk == 1
    assert cap_blk.out == ""
    assert "blocked" in cap_blk.err.lower()
    assert canary not in cap_blk.err


def test_digest_mismatch_precedence_over_floor_check(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Tampered digests fail with digest mismatch even when entries >= min_entries; valid digest preserves content_sha256_match."""
    rig_dir, b_path, m_path, bundle, manifest = _setup_rig_pair(tmp_path, entry_count=3)

    tampered_bundle = json.loads(json.dumps(bundle))
    tampered_bundle["content_sha256"] = _flip_hex_char(bundle["content_sha256"])
    tb_path = _write_json(tmp_path / "tampered_bundle.json", tampered_bundle)

    tampered_manifest = dict(manifest)
    tampered_manifest["bundle_sha256"] = _flip_hex_char(manifest["bundle_sha256"])
    tm_path = _write_json(tmp_path / "tampered_manifest.json", tampered_manifest)

    rc_tb, res_tb = _run_cli_json(
        ["telemetry", "bundle", "--verify-bundle", str(tb_path), "--min-entries", "1", "--json"], capsys
    )
    assert rc_tb == 1
    assert res_tb["content_sha256_match"] is False
    assert res_tb["error"] == "content_sha256_mismatch"
    assert res_tb["min_entries_ok"] is True

    rc_tm, res_tm = _run_cli_json(
        ["--rig-dir", str(rig_dir), "telemetry", "bundle", "--verify-manifest", str(tm_path), "--min-entries", "1", "--json"],
        capsys,
    )
    assert rc_tm == 1
    assert res_tm["bundle_sha256_match"] is False
    assert res_tm["error"] == "bundle_sha256_mismatch"
    assert res_tm["min_entries_ok"] is True

    rc_pm, res_pm = _run_cli_json(
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--verify-manifest", str(tm_path), "--min-entries", "1", "--json"],
        capsys,
    )
    assert rc_pm == 1
    assert res_pm["content_sha256_match"] is True
    assert res_pm["bundle_sha256_match"] is False
    assert res_pm["error"] == "bundle_sha256_mismatch"

    rc_fl, res_fl = _run_cli_json(
        ["telemetry", "bundle", "--verify-bundle", str(b_path), "--min-entries", "5", "--json"], capsys
    )
    assert rc_fl == 1
    assert res_fl["content_sha256_match"] is True
    _assert_floor_result(res_fl, expected_ok=False, floor=5, floor_ok=False, err="audit_entries_below_min_entries")


@pytest.mark.parametrize(
    "argv",
    [
        ["telemetry", "bundle", "--verify-bundle", "b.json", "--min-entries", "3"],
        ["telemetry", "bundle", "--verify-bundle=b.json", "--min-entries=3", "--json"],
        ["telemetry", "bundle", "--verify-manifest", "m.json", "--min-entries", "3"],
        ["telemetry", "bundle", "--verify-manifest=m.json", "--min-entries=3", "--json"],
        ["telemetry", "bundle", "--verify-bundle", "b.json", "--verify-manifest", "m.json", "--min-entries", "3"],
        ["telemetry", "bundle", "--verify-bundle=b.json", "--verify-manifest=m.json", "--min-entries=3", "--output", "out.json", "--json"],
    ],
)
def test_fast_path_parser_parity_with_min_entries(argv: list[str]) -> None:
    """try_fast_stateless_argv matches build_parser().parse_args for --min-entries variants."""
    parser = cli.build_parser()
    fast_ns = cli_dispatch.try_fast_stateless_argv(argv)
    slow_ns = parser.parse_args(argv)
    assert fast_ns is not None
    assert vars(fast_ns) == vars(slow_ns)


@pytest.mark.parametrize(
    "argv",
    [
        ["telemetry", "bundle", "--verify-bundle", "b.json", "--min-entries", "abc"],
        ["telemetry", "bundle", "--verify-bundle", "b.json", "--min-entries=abc"],
        ["telemetry", "bundle", "--verify-manifest", "m.json", "--min-entries", "abc"],
        ["telemetry", "bundle", "--verify-bundle", "b.json", "--verify-manifest", "m.json", "--min-entries", "abc"],
    ],
)
def test_fast_path_parser_returns_none_for_non_int_min_entries(argv: list[str]) -> None:
    """Non-integer --min-entries causes try_fast_stateless_argv to return None for argparse error reporting."""
    assert cli_dispatch.try_fast_stateless_argv(argv) is None


def test_guide_sync_telemetry_min_entries_and_l1_token_budget() -> None:
    """GUIDE_TOPICS['telemetry'] documents --min-entries keys/flags and L1 guide stays <= 250 tokens."""
    topic = GUIDE_TOPICS["telemetry"]
    assert "--min-entries" in topic["flags"]
    assert any("--min-entries" in cmd for cmd in topic["commands"])
    for key in ("min_entries", "min_entries_ok", "audit_entries"):
        assert key in topic["json_keys"]

    l1_text = render_guide(tier="L1")
    assert estimate_text_tokens(l1_text)["estimated_tokens_composite"] <= 250
