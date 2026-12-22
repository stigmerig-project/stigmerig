"""Hermetic unit tests for Cycle 11 Track A: compliance.js (/api/policy) and `audit witness --verify`."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.cli_dispatch import _load_witness_receipt  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.nist_report import build_audit_witness  # noqa: E402

UI_DIR = SRC_DIR / "stigmerig" / "ui"


def _init_rig(base: Path, name: str = "repo") -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=base / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    return rig


def test_compliance_js_track_a_policy_integration_node_vm() -> None:
    """Modular audit_view.js fetches /api/policy in parallel with zero HTML sinks and registers cleanly."""
    node_bin: Optional[str] = shutil.which("node")
    if not node_bin:
        pytest.skip("node not found on PATH")
    audit_path = (UI_DIR / "views" / "audit_view.js").resolve()
    contract_path = (UI_DIR / "shared" / "plugin_contract.js").resolve()
    raw = audit_path.read_text(encoding="utf-8")
    assert "/api/policy" in raw and "/api/doctor" in raw and "/api/nist-report" in raw and "/api/bundle" in raw
    for bad in ("inner" + "HTML", "outer" + "HTML", "document.write"):
        assert bad not in raw
    proc = subprocess.run(
        [
            node_bin,
            "--input-type=module",
            "-e",
            f"const c = await import('{contract_path.as_uri()}');"
            f"await import('{audit_path.as_uri()}');"
            "if (!c.ViewRegistry.get('audit')) process.exit(2);",
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr


def test_audit_witness_verify_valid_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`stigmerig audit witness --verify <path>` exits 0 on a valid witness receipt."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="track-a")
    wit_path = tmp_path / "witness.json"
    wit_path.write_text(json.dumps(build_audit_witness(rig.rig_dir)), encoding="utf-8")

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness", "--verify", str(wit_path)])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True
    assert out["prefix_only"] is False
    assert out["anchor_verified"] is False


def test_audit_witness_verify_oversized_receipt(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Witness receipt > 1,048,576 bytes exits 1 with error == 'witness_file_too_large'."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="track-a")
    oversized = tmp_path / "oversized_witness.json"
    oversized.write_text('{"pad": "' + ("A" * 1_048_600) + '"}', encoding="utf-8")
    assert oversized.stat().st_size > 1_048_576

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness", "--verify", str(oversized)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["error"] == "witness_file_too_large"


@pytest.mark.parametrize(
    "blocked_path",
    [
        "../x.json",
        ".git/x.json",
        ".worktrees/x.json",
        ".env.local",
        ".git./x.json",
    ],
)
def test_audit_witness_verify_blocked_paths(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    blocked_path: str,
) -> None:
    """Traversal, protected dirs, .env.*, and Windows trailing-dot paths exit 1 with 'witness_path_blocked'."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="track-a")
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)

    assert _load_witness_receipt(blocked_path) == (None, "witness_path_blocked")

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness", "--verify", blocked_path])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["error"] == "witness_path_blocked"


def test_audit_witness_verify_symlink_or_junction_blocked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mocked _is_link_or_junction returning True exits 1 with error == 'witness_symlink_blocked'."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="track-a")
    target = tmp_path / "linked_witness.json"
    target.write_text(json.dumps(build_audit_witness(rig.rig_dir)), encoding="utf-8")

    import stigmerig.db as db_mod

    monkeypatch.setattr(db_mod, "_is_link_or_junction", lambda p: Path(p).name == "linked_witness.json")
    assert _load_witness_receipt(str(target)) == (None, "witness_symlink_blocked")

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness", "--verify", str(target)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["error"] == "witness_symlink_blocked"


@pytest.mark.parametrize(
    "raw_content",
    [
        '{"unclosed": "json"',
        '["not", "a", "dict"]',
        '"just a string"',
        "12345",
    ],
)
def test_audit_witness_verify_malformed_or_nondict_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], raw_content: str
) -> None:
    """Malformed or non-dict JSON witness files exit 1 with error == 'invalid_witness_json'."""
    rig = _init_rig(tmp_path)
    rig.log_audit("TSK-1", "verify", "agent-a", "verified", payload="track-a")
    bad_file = tmp_path / "bad_witness.json"
    bad_file.write_text(raw_content, encoding="utf-8")

    assert _load_witness_receipt(str(bad_file)) == (None, "invalid_witness_json")

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "audit", "witness", "--verify", str(bad_file)])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["error"] == "invalid_witness_json"
