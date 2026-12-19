"""Hermetic unit tests for Cycle 37 Track B: signed git-tag witness anchoring and AU-10 evaluation."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, nist_report  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.nist_report import (  # noqa: E402
    _verify_git_tag_anchor,
    anchor_witness_to_git_tag,
    build_audit_witness,
    build_nist_compliance_report,
    verify_audit_witness,
)

AU10_ID = "CAISI Tenet 10 / SP 800-53 AU-10"


def _make_rig_with_git(tmp_path: Path, name: str = "repo") -> StigmeRigDB:
    repo_root = tmp_path / name
    (repo_root / ".git").mkdir(parents=True, exist_ok=True)
    rig = StigmeRigDB(rig_dir=repo_root / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.log_audit("TSK-AU10-1", "verify", "agent-1", "verified", payload="ok")
    return rig


def _au10_row(report: Dict[str, Any]) -> Dict[str, Any]:
    for row in report["controls"]:
        if row["control_id"] == AU10_ID:
            return row
    raise AssertionError(f"Missing {AU10_ID} row in report")


def _lookup_mock_tag(tags: Dict[str, Dict[str, Any]], key: str) -> Any:
    return tags.get(key) or next((v for v in tags.values() if v["oid"] == key), None)


def _store_mock_tag(tags: Dict[str, Dict[str, Any]], git_args: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
    cmd = ["git", *git_args]
    signed, tag_name, note = git_args[1] == "-s", git_args[2], git_args[4]
    if tag_name in tags:
        return subprocess.CompletedProcess(cmd, 128, stdout="", stderr=f"fatal: tag '{tag_name}' already exists")
    sig_block = "\n-----BEGIN PGP SIGNATURE-----\niQIzBAABCAAdFiEEFakeTestSigBlockForUnitTestOnly\n-----END PGP SIGNATURE-----\n" if signed else ""
    tags[tag_name] = {"signed": signed, "raw": f"object deadbeef\ntype commit\ntag {tag_name}\ntagger Test <t@local>\n\n{note}{sig_block}", "oid": f"{len(tags) + 1:040x}"}
    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")


def _install_mock_git_tag_store(monkeypatch: pytest.MonkeyPatch) -> Dict[str, Dict[str, Any]]:
    """Install an in-memory mock for nist_report._run_witness_git supporting -a, -s, cat-file, verify-tag."""
    tags: Dict[str, Dict[str, Any]] = {}

    def _mock_git(repo_root: Path, *git_args: str) -> subprocess.CompletedProcess[str]:
        cmd = ["git", *git_args]
        if len(git_args) >= 5 and git_args[0] == "tag" and git_args[1] in ("-a", "-s") and git_args[3] == "-m":
            return _store_mock_tag(tags, git_args)
        if git_args[0] == "rev-parse":
            entry = tags.get(git_args[-1].removeprefix("refs/tags/"))
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{entry['oid']}\n", stderr="") if entry else subprocess.CompletedProcess(cmd, 128, stdout="", stderr="fatal: ambiguous")
        if len(git_args) == 3 and git_args[0] == "cat-file" and git_args[1] == "tag":
            entry = _lookup_mock_tag(tags, git_args[2])
            return subprocess.CompletedProcess(cmd, 0, stdout=entry["raw"], stderr="") if entry else subprocess.CompletedProcess(cmd, 128, stdout="", stderr="fatal: Not valid")
        if len(git_args) == 2 and git_args[0] == "verify-tag":
            entry = _lookup_mock_tag(tags, git_args[1])
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="gpg: Good signature") if (entry and entry["signed"]) else subprocess.CompletedProcess(cmd, 1, stdout="", stderr="error: no signature")
        raise AssertionError(f"Unexpected git args in mock: {git_args!r}")

    monkeypatch.setattr(nist_report, "_run_witness_git", _mock_git)
    return tags


def test_anchor_witness_to_git_tag_signed_uses_git_tag_s_and_sets_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """anchor_witness_to_git_tag(..., sign=True) invokes git tag -s and records signed anchor metadata."""
    rig = _make_rig_with_git(tmp_path, "anchor_signed")
    witness = build_audit_witness(rig.rig_dir)
    calls: list[tuple[Path, tuple[str, ...]]] = []

    def _mock_git(repo_root: Path, *git_args: str) -> subprocess.CompletedProcess[str]:
        calls.append((repo_root, git_args))
        if git_args[0] == "tag":
            return subprocess.CompletedProcess(["git", *git_args], 0, stdout="", stderr="")
        if git_args[0] == "rev-parse":
            return subprocess.CompletedProcess(["git", *git_args], 0, stdout="a" * 40 + "\n", stderr="")
        raise AssertionError(f"Unexpected git call: {git_args!r}")

    monkeypatch.setattr(nist_report, "_run_witness_git", _mock_git)
    anchored = anchor_witness_to_git_tag(rig.rig_dir, witness, "witness/signed-v1", sign=True)

    assert len(calls) == 2
    tag_call_args = calls[0][1]
    assert tag_call_args[:4] == ("tag", "-s", "witness/signed-v1", "-m")
    assert anchored["anchor_status"] == "anchored_signed_git_tag"
    assert anchored["anchor"]["kind"] == "git_tag"
    assert anchored["anchor"]["ref"] == "witness/signed-v1"
    assert anchored["anchor"]["signed"] is True
    assert anchored["anchor"]["tag_oid"] == "a" * 40

    def _fail_sign(repo_root: Path, *git_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(["git", *git_args], 1, stdout="", stderr="gpg failed to sign the data")

    monkeypatch.setattr(nist_report, "_run_witness_git", _fail_sign)
    with pytest.raises(RuntimeError, match="git tag failed"):
        anchor_witness_to_git_tag(rig.rig_dir, witness, "witness/signed-fail", sign=True)


def _build_sig_strip_tag_bodies(merkle_root: str) -> Dict[str, str]:
    payload_json = json.dumps({"merkle_root": merkle_root})
    return {
        "wit/pgp": f"object deadbeef\ntype commit\ntag wit/pgp\ntagger T <t@l>\n\n{payload_json}\n-----BEGIN PGP SIGNATURE-----\niQIzBAABCAAdFiEEExamplePGPSig\n-----END PGP SIGNATURE-----\n",
        "wit/ssh": f"object deadbeef\ntype commit\ntag wit/ssh\ntagger T <t@l>\n\n{payload_json}\n-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTk\n-----END SSH SIGNATURE-----\n",
        "wit/unsigned": f"object deadbeef\ntype commit\ntag wit/unsigned\ntagger T <t@l>\n\n{payload_json}\n",
    }


def test_verify_git_tag_anchor_strips_pgp_and_ssh_blocks_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_verify_git_tag_anchor strips PGP and SSH signature blocks before JSON parsing and enforces verify-tag."""
    repo_root = tmp_path / "sig_strip"
    repo_root.mkdir()
    merkle_root = "b" * 64
    tag_bodies = _build_sig_strip_tag_bodies(merkle_root)
    verify_rc, verify_calls = {"value": 0}, []

    def _mock_git(root: Path, *git_args: str) -> subprocess.CompletedProcess[str]:
        if git_args[0] == "rev-parse":
            return subprocess.CompletedProcess(["git", *git_args], 128, stdout="", stderr="no oid")
        if git_args[0] == "cat-file" and git_args[1] == "tag":
            return subprocess.CompletedProcess(["git", *git_args], 0, stdout=tag_bodies[git_args[2]], stderr="")
        if git_args[0] == "verify-tag":
            verify_calls.append(git_args[1])
            return subprocess.CompletedProcess(["git", *git_args], verify_rc["value"], stdout="", stderr="")
        raise AssertionError(f"Unexpected git args: {git_args!r}")

    monkeypatch.setattr(nist_report, "_run_witness_git", _mock_git)
    assert _verify_git_tag_anchor(repo_root, {"kind": "git_tag", "ref": "wit/pgp", "signed": True}, merkle_root) == (True, True, "git_tag:wit/pgp")
    assert _verify_git_tag_anchor(repo_root, {"kind": "git_tag", "ref": "wit/ssh", "signed": True}, merkle_root) == (True, True, "git_tag:wit/ssh")
    assert _verify_git_tag_anchor(repo_root, {"kind": "git_tag", "ref": "wit/unsigned", "signed": False}, merkle_root, require_signed=True) == (True, True, "git_tag:wit/unsigned")
    assert _verify_git_tag_anchor(repo_root, {"kind": "git_tag", "ref": "wit/unsigned", "signed": False}, merkle_root, require_signed=False) == (True, False, "git_tag:wit/unsigned")
    assert verify_calls == ["wit/pgp", "wit/ssh", "wit/unsigned"]

    verify_rc["value"] = 1
    fail_signed = _verify_git_tag_anchor(repo_root, {"kind": "git_tag", "ref": "wit/pgp", "signed": True}, merkle_root)
    fail_req = _verify_git_tag_anchor(repo_root, {"kind": "git_tag", "ref": "wit/unsigned", "signed": False}, merkle_root, require_signed=True)
    assert not fail_signed[0] and not fail_signed[1] and "signature verification failed" in fail_signed[2]
    assert not fail_req[0] and not fail_req[1] and "signature verification failed" in fail_req[2]


def test_verify_audit_witness_anchor_signed_and_require_signed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """verify_audit_witness reports anchor_signed accurately and enforces require_signed=True."""
    rig = _make_rig_with_git(tmp_path, "verify_signed")
    _install_mock_git_tag_store(monkeypatch)
    base_witness = build_audit_witness(rig.rig_dir)

    signed_wit = anchor_witness_to_git_tag(rig.rig_dir, base_witness, "wit/signed", sign=True)
    unsigned_wit = anchor_witness_to_git_tag(rig.rig_dir, base_witness, "wit/unsigned", sign=False)

    # Signed tag matches live Merkle root -> anchor_signed=True.
    res_signed = verify_audit_witness(rig.rig_dir, signed_wit)
    assert res_signed["ok"] is True
    assert res_signed["prefix_only"] is False
    assert res_signed["anchor_verified"] is True
    assert res_signed["anchor_signed"] is True

    res_signed_req = verify_audit_witness(rig.rig_dir, signed_wit, require_signed=True)
    assert res_signed_req["ok"] is True
    assert res_signed_req["anchor_signed"] is True

    # Unsigned tag passes when require_signed=False with anchor_signed=False.
    res_unsigned = verify_audit_witness(rig.rig_dir, unsigned_wit, require_signed=False)
    assert res_unsigned["ok"] is True
    assert res_unsigned["anchor_verified"] is True
    assert res_unsigned["anchor_signed"] is False

    # Unsigned tag fails when require_signed=True.
    res_unsigned_req = verify_audit_witness(rig.rig_dir, unsigned_wit, require_signed=True)
    assert res_unsigned_req["ok"] is False
    assert res_unsigned_req["anchor_verified"] is False
    assert res_unsigned_req["anchor_signed"] is False

    # Unanchored (anchor=None) passes when require_signed=False, fails when require_signed=True.
    res_none = verify_audit_witness(rig.rig_dir, base_witness, require_signed=False)
    assert res_none["ok"] is True
    assert res_none["anchor_verified"] is False
    assert res_none["anchor_signed"] is False

    res_none_req = verify_audit_witness(rig.rig_dir, base_witness, require_signed=True)
    assert res_none_req["ok"] is False
    assert res_none_req["anchor_verified"] is False
    assert res_none_req["anchor_signed"] is False
    assert "Signed git tag anchor required" in res_none_req["message"]


def test_build_nist_compliance_report_au10_upgrade_conditions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AU-10 upgrades to 'met' only when ok=True, prefix_only=False, and anchor_signed=True."""
    rig = _make_rig_with_git(tmp_path, "au10_report")
    _install_mock_git_tag_store(monkeypatch)
    base_witness = build_audit_witness(rig.rig_dir)
    unsigned_witness = anchor_witness_to_git_tag(rig.rig_dir, base_witness, "wit/au10-unsigned", sign=False)
    signed_witness = anchor_witness_to_git_tag(rig.rig_dir, base_witness, "wit/au10-signed", sign=True)

    # 1. No witness -> partial.
    assert _au10_row(build_nist_compliance_report(rig.rig_dir))["status"] == "partial"

    # 2. Unanchored witness -> partial.
    assert _au10_row(build_nist_compliance_report(rig.rig_dir, witness=base_witness))["status"] == "partial"

    # 3. Unsigned git-tag witness -> partial.
    assert _au10_row(build_nist_compliance_report(rig.rig_dir, witness=unsigned_witness))["status"] == "partial"

    # 4. Signed git-tag witness matching exact live head (ok=True, prefix_only=False, anchor_signed=True) -> met.
    met_row = _au10_row(build_nist_compliance_report(rig.rig_dir, witness=signed_witness))
    assert met_row["status"] == "met"
    assert "anchor_status=signed_git_tag" in met_row["evidence"]

    # 5. Append another audit entry so witness becomes prefix_only=True -> reverts to partial.
    rig.log_audit("TSK-AU10-2", "follow_up", "agent-1", "verified", payload="after-tag")
    prefix_ver = verify_audit_witness(rig.rig_dir, signed_witness, require_signed=True)
    assert prefix_ver["ok"] is True
    assert prefix_ver["prefix_only"] is True
    assert prefix_ver["anchor_signed"] is True

    prefix_row = _au10_row(build_nist_compliance_report(rig.rig_dir, witness=signed_witness))
    assert prefix_row["status"] == "partial"


def test_cli_audit_witness_sign_without_anchor_git_tag_raises_value_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`audit witness --sign` without `--anchor-git-tag` raises ValueError in flag validation and exits 1 in CLI."""
    parser = cli.build_parser()
    args = parser.parse_args(["audit", "witness", "--sign"])

    with pytest.raises(ValueError, match="--sign requires --anchor-git-tag"):
        cli._validate_audit_witness_flags(args)

    with pytest.raises(ValueError, match="--sign requires --anchor-git-tag"):
        cli._validate_cli_command_flags(args)

    rig = _make_rig_with_git(tmp_path, "cli_sign_err")
    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness", "--sign"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "--sign requires --anchor-git-tag" in err


def test_build_nist_compliance_report_does_not_import_stigmerig_db_in_fresh_subprocess(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """build_nist_compliance_report (with and without signed witness) never imports stigmerig.db."""
    rig = _make_rig_with_git(tmp_path, "iso_au10")
    tags = _install_mock_git_tag_store(monkeypatch)
    base_witness = build_audit_witness(rig.rig_dir)
    signed_witness = anchor_witness_to_git_tag(rig.rig_dir, base_witness, "wit/iso-signed", sign=True)
    wit_path = tmp_path / "signed_witness.json"
    wit_path.write_text(json.dumps(signed_witness), encoding="utf-8")
    tag_raw = tags["wit/iso-signed"]["raw"]

    script = "\n".join(
        [
            "import json, subprocess, sys",
            "from pathlib import Path",
            "from stigmerig import nist_report",
            "rig_dir = Path(sys.argv[1])",
            "witness = json.loads(Path(sys.argv[2]).read_text(encoding='utf-8'))",
            "tag_raw = sys.argv[3]",
            "def _mock_git(repo_root, *git_args):",
            "    if git_args[0] == 'rev-parse':",
            "        return subprocess.CompletedProcess(['git', *git_args], 0, stdout='" + tags["wit/iso-signed"]["oid"] + "\\n', stderr='')",
            "    if git_args[:2] == ('cat-file', 'tag'):",
            "        return subprocess.CompletedProcess(['git', *git_args], 0, stdout=tag_raw, stderr='')",
            "    if git_args[0] == 'verify-tag':",
            "        return subprocess.CompletedProcess(['git', *git_args], 0, stdout='', stderr='')",
            "    raise AssertionError(git_args)",
            "nist_report._run_witness_git = _mock_git",
            "rep_plain = nist_report.build_nist_compliance_report(rig_dir)",
            "rep_signed = nist_report.build_nist_compliance_report(rig_dir, witness=witness)",
            "au10_plain = next(r['status'] for r in rep_plain['controls'] if 'AU-10' in r['control_id'])",
            "au10_signed = next(r['status'] for r in rep_signed['controls'] if 'AU-10' in r['control_id'])",
            "print(json.dumps({'db_imported': 'stigmerig.db' in sys.modules, 'au10_plain': au10_plain, 'au10_signed': au10_signed}))",
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-c", script, str(rig.rig_dir), str(wit_path), tag_raw],
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": str(SRC_DIR)},
    )
    assert proc.returncode == 0, proc.stderr
    out = json.loads(proc.stdout)
    assert out["db_imported"] is False
    assert out["au10_plain"] == "partial"
    assert out["au10_signed"] == "met"
