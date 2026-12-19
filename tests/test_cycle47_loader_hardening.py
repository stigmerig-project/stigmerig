"""Cycle 47 regression tests for loader hardening (CAND-01 / CAND-15)."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from stigmerig.db import StigmeRigDB
from stigmerig.db_helpers import (
    _MAX_RIG_JSON_BYTES,
    _MAX_TELEMETRY_FILE_BYTES,
    apply_rig_profile,
    load_require_distinct_model_family,
)
from stigmerig.nist_report import (
    _build_witness_cache_key,
    _extract_witness_anchor_tag,
    _read_rig_json_safe,
)


def _deep_json(depth: int = 1200) -> str:
    return ("[" * depth) + "0" + ("]" * depth)


def test_extract_witness_anchor_tag_dict_and_validation() -> None:
    assert _extract_witness_anchor_tag({"anchor": {"ref": "audit-v1"}}) == "audit-v1"
    assert _extract_witness_anchor_tag({"anchor": {"ref": "refs-ok/v1"}}) == "refs-ok/v1"
    assert _extract_witness_anchor_tag({"anchor": "audit-v2"}) is None
    for bad in ("../evil", "a..b", "foo.lock", "bad//tag", "", "   ", "  padded  "):
        assert _extract_witness_anchor_tag({"anchor": {"ref": bad}}) is None
    assert _extract_witness_anchor_tag({"anchor": {"ref": 123}}) is None
    assert _extract_witness_anchor_tag({"anchor": {}}) is None


def test_build_witness_cache_key_tracks_dict_ref_and_bypasses_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    git_dir = tmp_path / ".git"
    tag_dir = git_dir / "refs" / "tags" / "sub"
    tag_dir.mkdir(parents=True)
    tag_file = tag_dir / "audit-v1"
    tag_file.write_text("0" * 40 + "\n", encoding="utf-8")
    packed_refs = git_dir / "packed-refs"
    packed_refs.write_text("", encoding="utf-8")

    audit = {"entries": 3, "merkle_root": "a" * 64, "head_hash": "b" * 64}
    key1 = _build_witness_cache_key(rig_dir, audit, "c" * 64, {"anchor": {"ref": "sub/audit-v1"}})
    assert key1 is not None
    assert len(key1[-1]) == 4
    assert key1[-1][-1] > 0

    key_bad = _build_witness_cache_key(rig_dir, audit, "c" * 64, {"anchor": {"ref": "../evil"}})
    assert key_bad is not None
    assert key_bad[-1] == (0, 0, 0, 0)

    # Monkeypatch reparse link checks so Windows unprivileged runs always verify bypass behavior.
    for linked_target in (git_dir, packed_refs, tag_dir, tag_file, rig_dir / "audit.db-wal"):
        monkeypatch.setattr(
            "stigmerig.nist_report._is_reparse_link",
            lambda p, tgt=linked_target: Path(p) == tgt,
        )
        assert _build_witness_cache_key(rig_dir, audit, "c" * 64, {"anchor": {"ref": "sub/audit-v1"}}) is None


def test_load_blocker_traps_doc_refuses_bad_files_without_clobber(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    missing = tmp_path / "missing.traps.json"
    assert StigmeRigDB._load_blocker_traps_doc(missing) == {"version": "1.0.0", "traps": []}

    big = tmp_path / "big.traps.json"
    big.write_bytes(b" " * (_MAX_TELEMETRY_FILE_BYTES + 1))
    assert StigmeRigDB._load_blocker_traps_doc(big) is None

    deep = tmp_path / "deep.traps.json"
    deep.write_text(_deep_json(1500), encoding="utf-8")
    assert StigmeRigDB._load_blocker_traps_doc(deep) is None

    real = tmp_path / "real.traps.json"
    real.write_text(json.dumps({"version": "1.0.0", "traps": [{"id": "T1"}]}), encoding="utf-8")
    assert StigmeRigDB._load_blocker_traps_doc(real)["traps"] == [{"id": "T1"}]

    monkeypatch.setattr("stigmerig.db._is_link_or_junction", lambda p: Path(p) == real)
    assert StigmeRigDB._load_blocker_traps_doc(real) is None


def test_record_blocker_trap_unlocked_does_not_clobber_corrupt_registry(tmp_path: Path) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig()
    traps_path = rig_dir / "traps.json"
    original = "{not valid json - preserve me"
    traps_path.write_text(original, encoding="utf-8")

    result = rig._record_blocker_trap_unlocked("TSK-1", "factory-exec", "db lock timeout")
    assert result is None
    assert traps_path.read_text(encoding="utf-8") == original


def test_rig_json_loaders_fail_closed_on_bad_files_and_symlinks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    assert _read_rig_json_safe(rig_dir) is None
    assert load_require_distinct_model_family(rig_dir) is False

    cfg = rig_dir / "rig.json"
    cfg.write_text(_deep_json(1500), encoding="utf-8")
    assert _read_rig_json_safe(rig_dir) is None
    with pytest.raises(ValueError):
        load_require_distinct_model_family(rig_dir)
    with pytest.raises(ValueError):
        apply_rig_profile(rig_dir, "team")

    cfg.write_bytes(b" " * (_MAX_RIG_JSON_BYTES + 1))
    with pytest.raises(ValueError):
        load_require_distinct_model_family(rig_dir)

    cfg.write_text(json.dumps({"require_distinct_model_family": True}), encoding="utf-8")
    assert load_require_distinct_model_family(rig_dir) is True
    assert _read_rig_json_safe(rig_dir) == {"require_distinct_model_family": True}

    monkeypatch.setattr("stigmerig.db_helpers._is_reparse_link", lambda p: Path(p) == cfg)
    monkeypatch.setattr("stigmerig.nist_report._is_reparse_link", lambda p: Path(p) == cfg)
    assert _read_rig_json_safe(rig_dir) is None
    with pytest.raises(ValueError, match="symlink|junction"):
        load_require_distinct_model_family(rig_dir)
    with pytest.raises(ValueError, match="symlink|junction"):
        apply_rig_profile(rig_dir, "team")


def test_recursion_error_explicitly_caught_on_low_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    (rig_dir / "rig.json").write_text('{"a": {"b": {"c": 1}}}', encoding="utf-8")

    def _boom(_s: str) -> object:
        raise RecursionError("simulated depth")

    monkeypatch.setattr("stigmerig.nist_report.json.loads", _boom)
    assert _read_rig_json_safe(rig_dir) is None
    monkeypatch.setattr("stigmerig.db_helpers.json.loads", _boom)
    with pytest.raises(ValueError, match="nested"):
        load_require_distinct_model_family(rig_dir)
    with pytest.raises(ValueError, match="nested"):
        apply_rig_profile(rig_dir, "team")
    monkeypatch.setattr("stigmerig.db.json.loads", _boom)
    traps = tmp_path / "traps.json"
    traps.write_text('{"version":"1.0.0","traps":[]}', encoding="utf-8")
    assert StigmeRigDB._load_blocker_traps_doc(traps) is None
