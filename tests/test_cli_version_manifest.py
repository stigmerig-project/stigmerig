"""Red-first tests for `stigmerig version manifest` CLI subcommand (A3.2)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from stigmerig import cli


def test_version_manifest_json_deterministic_and_under_8192(capsys) -> None:
    repo = Path(__file__).resolve().parents[1]
    rig_dir = repo / ".stigmerig"
    capsys.readouterr()
    rc1 = cli.main(["--rig-dir", str(rig_dir), "version", "manifest", "--json"])
    out1 = capsys.readouterr().out
    rc2 = cli.main(["--rig-dir", str(rig_dir), "version", "manifest", "--json"])
    out2 = capsys.readouterr().out
    assert rc1 == 0 and rc2 == 0
    assert out1 == out2
    assert len(out1.encode("utf-8")) < 8192
    data = json.loads(out1)
    assert data["schema_version"] == "1.0"
    assert "head_sha" in data and "tree_sha" in data


def test_version_manifest_writes_output_and_witness(tmp_path: Path, capsys) -> None:
    repo = Path(__file__).resolve().parents[1]
    witness = tmp_path / "witness.json"
    witness.write_bytes(b'{"w":1}')
    out_file = tmp_path / "release-manifest.json"
    capsys.readouterr()
    rc = cli.main([
        "--rig-dir", str(repo / ".stigmerig"),
        "version", "manifest",
        "--witness", str(witness),
        "--output", str(out_file),
        "--json",
    ])
    assert rc == 0
    assert out_file.is_file()
    loaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert loaded["witness_sha256"] == hashlib.sha256(b'{"w":1}').hexdigest()


def test_version_manifest_missing_witness_fails_closed(tmp_path: Path, capsys) -> None:
    repo = Path(__file__).resolve().parents[1]
    missing = tmp_path / "nope.json"
    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(repo / ".stigmerig"), "version", "manifest", "--witness", str(missing), "--json"])
    assert rc == 2
