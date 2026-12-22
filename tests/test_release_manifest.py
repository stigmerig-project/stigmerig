"""Red-first tests for deterministic stdlib release manifest builder (A1.3)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from stigmerig.versioning import build_release_manifest


def test_manifest_deterministic_and_under_8192_bytes() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    m1 = build_release_manifest(repo_root)
    m2 = build_release_manifest(repo_root)
    s1 = json.dumps(m1, sort_keys=True, separators=(",", ":"))
    s2 = json.dumps(m2, sort_keys=True, separators=(",", ":"))
    assert s1 == s2
    assert len(s1.encode("utf-8")) < 8192
    for key in ("schema_version", "version", "head_sha", "tree_sha", "files", "audit_head_hash"):
        assert key in m1
    assert isinstance(m1["files"], list) and len(m1["files"]) >= 1
    assert m1["files"] == sorted(m1["files"], key=lambda item: item["path"])


def test_manifest_includes_witness_sha256(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    witness = tmp_path / "witness.json"
    payload = b'{"signed":true}'
    witness.write_bytes(payload)
    manifest = build_release_manifest(repo_root, witness_path=witness)
    assert manifest["witness_sha256"] == hashlib.sha256(payload).hexdigest()


def test_manifest_missing_witness_fails_closed(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    missing = tmp_path / "does-not-exist.json"
    with pytest.raises(ValueError, match="witness"):
        build_release_manifest(repo_root, witness_path=missing)
