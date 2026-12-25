"""Hermetic unit tests for stigmerig.gate_blob_cache."""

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

from stigmerig import gate_blob_cache as gbc  # noqa: E402
from stigmerig.gate_blob_cache import (  # noqa: E402
    CACHE_REL_PATH,
    CACHE_SCHEMA_VERSION,
    cache_file_path,
    compute_config_digest,
    hash_blob_bytes,
    is_cache_bypassed,
    is_path_cache_eligible,
    load_blob_cache,
    reset_warning_state_for_tests,
    save_blob_cache,
    touch_lru_entry,
)

_SHA_A = hash_blob_bytes(b"alpha")
_SHA_B = hash_blob_bytes(b"beta")


@pytest.fixture(autouse=True)
def _reset_replace_warning() -> Any:
    reset_warning_state_for_tests()
    yield
    reset_warning_state_for_tests()


def _write_raw_cache(cache_path: Path, payload: Any) -> None:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps(payload), encoding="utf-8")


def test_cache_file_path_and_hash_blob_bytes(tmp_path: Path) -> None:
    rig_dir = tmp_path / ".stigmerig"
    assert cache_file_path(rig_dir) == rig_dir / CACHE_REL_PATH
    digest = hash_blob_bytes(b"hello world")
    assert len(digest) == 64
    assert digest == digest.lower()
    assert digest == "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"


def test_schema_v1_roundtrip_exact_keys_and_findings_equality(tmp_path: Path) -> None:
    cache_path = cache_file_path(tmp_path / ".stigmerig")
    cold_entries: dict[str, dict[str, Any]] = {
        "src/app.py": {
            "sha256": _SHA_A,
            "findings": [
                {"scanner": "traps", "id": "TRAP-1", "line": 4, "message": "avoid eval"},
            ],
        },
        "src/clean.py": {
            "sha256": _SHA_B,
            "findings": [],
        },
    }

    assert save_blob_cache(cache_path, "cfg-digest-1", "0.9.0", cold_entries) is True
    assert cache_path.is_file()

    raw_payload = json.loads(cache_path.read_text(encoding="utf-8"))
    assert set(raw_payload.keys()) == {"schema_version", "config_digest", "tool_version", "entries"}
    assert raw_payload["schema_version"] == CACHE_SCHEMA_VERSION == 1
    assert raw_payload["config_digest"] == "cfg-digest-1"
    assert raw_payload["tool_version"] == "0.9.0"
    assert raw_payload["entries"] == cold_entries

    warm_entries = load_blob_cache(cache_path, "cfg-digest-1", "0.9.0")
    assert warm_entries == cold_entries


def test_load_blob_cache_invalidates_on_missing_or_malformed_json(tmp_path: Path) -> None:
    cache_path = cache_file_path(tmp_path / ".stigmerig")
    assert load_blob_cache(cache_path, "cfg", "1.0") == {}

    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text("{not valid json", encoding="utf-8")
    assert load_blob_cache(cache_path, "cfg", "1.0") == {}

    cache_path.write_text('["not", "a", "dict"]', encoding="utf-8")
    assert load_blob_cache(cache_path, "cfg", "1.0") == {}


@pytest.mark.parametrize(
    ("schema_version", "config_digest", "tool_version"),
    [
        (2, "cfg", "1.0"),
        ("1", "cfg", "1.0"),
        (True, "cfg", "1.0"),
        (None, "cfg", "1.0"),
        (1, "other-cfg", "1.0"),
        (1, "cfg", "2.0"),
    ],
)
def test_load_blob_cache_invalidates_on_header_mismatch(
    tmp_path: Path,
    schema_version: Any,
    config_digest: str,
    tool_version: str,
) -> None:
    cache_path = cache_file_path(tmp_path / ".stigmerig")
    _write_raw_cache(
        cache_path,
        {
            "schema_version": schema_version,
            "config_digest": config_digest,
            "tool_version": tool_version,
            "entries": {"a.py": {"sha256": _SHA_A, "findings": []}},
        },
    )
    assert load_blob_cache(cache_path, "cfg", "1.0") == {}


@pytest.mark.parametrize(
    "bad_entries",
    [
        [],
        "not-a-dict",
        {"": {"sha256": _SHA_A, "findings": []}},
        {"a.py": "not-a-dict"},
        {"a.py": {"findings": []}},
        {"a.py": {"sha256": 123, "findings": []}},
        {"a.py": {"sha256": _SHA_A[:-1], "findings": []}},
        {"a.py": {"sha256": _SHA_A + "0", "findings": []}},
        {"a.py": {"sha256": "z" * 64, "findings": []}},
        {"a.py": {"sha256": _SHA_A, "findings": "not-a-list"}},
        {
            "valid.py": {"sha256": _SHA_A, "findings": []},
            "bad.py": {"sha256": "bad", "findings": []},
        },
    ],
)
def test_load_blob_cache_invalidates_whole_file_on_invalid_entries(
    tmp_path: Path,
    bad_entries: Any,
) -> None:
    cache_path = cache_file_path(tmp_path / ".stigmerig")
    _write_raw_cache(
        cache_path,
        {
            "schema_version": 1,
            "config_digest": "cfg",
            "tool_version": "1.0",
            "entries": bad_entries,
        },
    )
    assert load_blob_cache(cache_path, "cfg", "1.0") == {}


def test_touch_lru_entry_refreshes_order_evicts_oldest_and_clears_nonpositive() -> None:
    entries: dict[str, dict[str, Any]] = {}
    touch_lru_entry(entries, "a.py", {"sha256": _SHA_A, "findings": []}, max_entries=3)
    touch_lru_entry(entries, "b.py", {"sha256": _SHA_B, "findings": []}, max_entries=3)
    touch_lru_entry(entries, "c.py", {"sha256": _SHA_A, "findings": []}, max_entries=3)
    assert list(entries.keys()) == ["a.py", "b.py", "c.py"]

    # Touching existing key moves it to MRU end and updates its value.
    updated_a = {"sha256": _SHA_B, "findings": [{"id": "X"}]}
    touch_lru_entry(entries, "a.py", updated_a, max_entries=3)
    assert list(entries.keys()) == ["b.py", "c.py", "a.py"]
    assert entries["a.py"] == updated_a

    # Adding a 4th key evicts LRU ("b.py").
    touch_lru_entry(entries, "d.py", {"sha256": _SHA_A, "findings": []}, max_entries=3)
    assert list(entries.keys()) == ["c.py", "a.py", "d.py"]

    # max_entries <= 0 clears all entries.
    touch_lru_entry(entries, "e.py", {"sha256": _SHA_A, "findings": []}, max_entries=0)
    assert entries == {}

    touch_lru_entry(entries, "f.py", {"sha256": _SHA_A, "findings": []}, max_entries=2)
    touch_lru_entry(entries, "g.py", {"sha256": _SHA_A, "findings": []}, max_entries=-1)
    assert entries == {}


def test_is_cache_bypassed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CI", raising=False)
    assert is_cache_bypassed() is False
    assert is_cache_bypassed(no_cache=False, release_check=False) is False

    monkeypatch.setenv("CI", "")
    assert is_cache_bypassed() is False

    monkeypatch.setenv("CI", "   ")
    assert is_cache_bypassed() is False

    monkeypatch.setenv("CI", "1")
    assert is_cache_bypassed() is True

    monkeypatch.setenv("CI", "true")
    assert is_cache_bypassed() is True

    monkeypatch.delenv("CI", raising=False)
    assert is_cache_bypassed(no_cache=True) is True
    assert is_cache_bypassed(release_check=True) is True


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        ".",
        "./",
        "src\x00.py",
        "/etc/passwd",
        "\\windows\\system32\\cmd.exe",
        "C:relative.py",
        "C:\\repo\\file.py",
        "D:/repo/file.py",
        "../outside.py",
        "src/../../outside.py",
        ".stigmerig/rig.json",
        "nested/.stigmerig/cache.json",
        ".worktrees/TSK-1/app.py",
        "Restricted/secret.md",
        "restricted/sub/note.txt",
        "Personal/diary.md",
        "personal/taxes.csv",
    ],
)
def test_is_path_cache_eligible_rejects_unsafe_and_excluded_paths(
    tmp_path: Path,
    bad_path: str,
) -> None:
    ws_root = tmp_path / "ws"
    ws_root.mkdir()
    assert is_path_cache_eligible(bad_path, ws_root) is False


def test_is_path_cache_eligible_allows_normal_paths_and_rejects_sentinel_dirs(
    tmp_path: Path,
) -> None:
    ws_root = tmp_path / "ws"
    (ws_root / "src" / "pkg").mkdir(parents=True)
    (ws_root / "vault" / "nested").mkdir(parents=True)
    (ws_root / "vault" / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")

    assert is_path_cache_eligible("README.md", ws_root) is True
    assert is_path_cache_eligible("src/pkg/module.py", ws_root) is True
    assert is_path_cache_eligible("src\\pkg\\module.py", ws_root) is True

    # Direct parent or ancestor containing sentinel must be rejected.
    assert is_path_cache_eligible("vault/file.txt", ws_root) is False
    assert is_path_cache_eligible("vault/nested/deep.txt", ws_root) is False


def test_reparse_and_symlink_fail_closed_across_operations(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws_root = tmp_path / "ws"
    rig_dir = ws_root / ".stigmerig"
    rig_dir.mkdir(parents=True)
    cache_path = cache_file_path(rig_dir)
    assert save_blob_cache(cache_path, "cfg", "1.0", {"src/a.py": {"sha256": _SHA_A, "findings": []}}) is True

    # 1. is_path_cache_eligible rejects when has_ancestor_reparse_link is True
    monkeypatch.setattr(gbc, "has_ancestor_reparse_link", lambda _p: True)
    assert is_path_cache_eligible("src/a.py", ws_root) is False
    monkeypatch.setattr(gbc, "has_ancestor_reparse_link", lambda _p: False)

    # 2. is_path_cache_eligible rejects when target or intermediate parent is a reparse/junction
    linked_dir = ws_root / "src"
    monkeypatch.setattr(gbc, "is_reparse_or_junction", lambda p: p == linked_dir)
    assert is_path_cache_eligible("src/a.py", ws_root) is False

    # 3. load_blob_cache returns {} when cache_path or parent is a reparse/junction
    monkeypatch.setattr(gbc, "is_reparse_or_junction", lambda p: p == cache_path)
    assert load_blob_cache(cache_path, "cfg", "1.0") == {}

    monkeypatch.setattr(gbc, "is_reparse_or_junction", lambda p: p == cache_path.parent)
    assert load_blob_cache(cache_path, "cfg", "1.0") == {}

    # 4. save_blob_cache returns False and refuses write on reparse/ancestor link
    new_cache = cache_file_path(tmp_path / "other_rig")
    monkeypatch.setattr(gbc, "is_reparse_or_junction", lambda p: p == new_cache.parent)
    assert save_blob_cache(new_cache, "cfg", "1.0", {}) is False
    assert not new_cache.exists()

    monkeypatch.setattr(gbc, "is_reparse_or_junction", lambda _p: False)
    monkeypatch.setattr(gbc, "has_ancestor_reparse_link", lambda _p: True)
    assert save_blob_cache(new_cache, "cfg", "1.0", {}) is False
    assert not new_cache.exists()


def test_save_blob_cache_permission_error_cleans_tmp_preserves_file_and_warns_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cache_path = cache_file_path(tmp_path / ".stigmerig")
    initial_entries = {"old.py": {"sha256": _SHA_A, "findings": []}}
    assert save_blob_cache(cache_path, "cfg", "1.0", initial_entries) is True
    original_bytes = cache_path.read_bytes()

    def raise_perm_error(_src: Any, _dst: Any) -> None:
        raise PermissionError("file locked by AV")

    monkeypatch.setattr(os, "replace", raise_perm_error)

    # First failure: returns False, leaves original intact, cleans temp file, warns once.
    assert save_blob_cache(cache_path, "cfg", "1.0", {"new.py": {"sha256": _SHA_B, "findings": []}}) is False
    assert cache_path.read_bytes() == original_bytes
    leftover_tmps = [p for p in cache_path.parent.iterdir() if p.name.startswith(".gate_blobs_")]
    assert leftover_tmps == []
    err1 = capsys.readouterr().err
    assert "warning:" in err1
    assert str(cache_path) in err1

    # Second failure in same process: suppresses duplicate warning.
    assert save_blob_cache(cache_path, "cfg", "1.0", {"new.py": {"sha256": _SHA_B, "findings": []}}) is False
    err2 = capsys.readouterr().err
    assert err2 == ""

    # After reset_warning_state_for_tests(), warning emits again once.
    reset_warning_state_for_tests()
    assert save_blob_cache(cache_path, "cfg", "1.0", {"new.py": {"sha256": _SHA_B, "findings": []}}) is False
    err3 = capsys.readouterr().err
    assert "warning:" in err3


def test_compute_config_digest_deterministic_and_sensitive_to_all_inputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    rig_json = rig_dir / "rig.json"
    trap_a = rig_dir / "traps_a.json"
    trap_b = rig_dir / "traps_b.json"
    baseline_a = rig_dir / "baseline_a.json"
    baseline_b = rig_dir / "baseline_b.json"

    rig_json.write_text('{"version": 1}\n', encoding="utf-8")
    trap_a.write_text('{"traps": ["t1"]}\n', encoding="utf-8")
    trap_b.write_text('{"traps": ["t2"]}\n', encoding="utf-8")
    baseline_a.write_text('{"baseline": ["b1"]}\n', encoding="utf-8")
    baseline_b.write_text('{"baseline": ["b2"]}\n', encoding="utf-8")

    d1 = compute_config_digest(rig_dir, [trap_a, trap_b], [baseline_a, baseline_b], ["secrets", "traps"])
    d2 = compute_config_digest(rig_dir, [trap_b, trap_a], [baseline_b, baseline_a], ["traps", "secrets"])
    assert len(d1) == 64
    assert d1 == d2

    # Mutating rig.json changes digest.
    rig_json.write_text('{"version": 2}\n', encoding="utf-8")
    d_rig = compute_config_digest(rig_dir, [trap_a, trap_b], [baseline_a, baseline_b], ["secrets", "traps"])
    assert d_rig != d1
    rig_json.write_text('{"version": 1}\n', encoding="utf-8")

    # Mutating a trap file changes digest.
    trap_a.write_text('{"traps": ["t1-modified"]}\n', encoding="utf-8")
    d_trap = compute_config_digest(rig_dir, [trap_a, trap_b], [baseline_a, baseline_b], ["secrets", "traps"])
    assert d_trap != d1
    trap_a.write_text('{"traps": ["t1"]}\n', encoding="utf-8")

    # Mutating a baseline file changes digest.
    baseline_a.write_text('{"baseline": ["b1-modified"]}\n', encoding="utf-8")
    d_base = compute_config_digest(rig_dir, [trap_a, trap_b], [baseline_a, baseline_b], ["secrets", "traps"])
    assert d_base != d1
    baseline_a.write_text('{"baseline": ["b1"]}\n', encoding="utf-8")

    # Mutating scanners list changes digest.
    d_scan = compute_config_digest(rig_dir, [trap_a, trap_b], [baseline_a, baseline_b], ["secrets"])
    assert d_scan != d1

    # Missing file vs reparse file produce distinct digests.
    missing_trap = rig_dir / "missing_trap.json"
    d_missing = compute_config_digest(rig_dir, [missing_trap], [], ["secrets"])
    monkeypatch.setattr(gbc, "is_reparse_or_junction", lambda p: p == missing_trap)
    d_reparse = compute_config_digest(rig_dir, [missing_trap], [], ["secrets"])
    assert d_missing != d_reparse
