"""Hermetic unit tests for incremental SHA-256 gate_scan_cache.json in traps_cache and gate."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import __version__  # noqa: E402
from stigmerig import gate as gate_mod  # noqa: E402
from stigmerig import gate_blob_cache as gbc  # noqa: E402
from stigmerig.gate import run_gate  # noqa: E402
from stigmerig.gate_blob_cache import (  # noqa: E402
    CACHE_SCHEMA_VERSION,
    cache_file_path,
    compute_config_digest,
    hash_blob_bytes,
    load_blob_cache,
    save_blob_cache,
)

_SYNTH_TRAP_CALL = "FORBIDDEN_TEST_" + "CALL()"
_SYNTH_AWS_SECRET = "AKIA" + "1234567890ABCDEF"
_SYNTH_AWS_ALT = "AKIA" + "0000000000000001"


@pytest.fixture(autouse=True)
def _clear_ci_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ensure CI=true on GitHub Actions does not bypass gate blob cache assertions."""
    monkeypatch.delenv("CI", raising=False)


def _write_trap_registry(rig_dir: Path, traps: List[Dict[str, Any]]) -> Path:
    reg_path = rig_dir / "traps.json"
    reg_path.write_text(json.dumps({"version": 1, "traps": traps}, indent=2) + "\n", encoding="utf-8")
    return reg_path


def _sample_trap(trap_id: str = "TRAP-TEST-001", pattern: str = r"\bFORBIDDEN_TEST_CALL\(") -> Dict[str, Any]:
    return {
        "id": trap_id,
        "title": "Avoid forbidden test call",
        "domain": "security",
        "status": "promoted",
        "trigger_pattern": pattern,
        "match_mode": "line",
        "target_globs": ["*.py"],
        "forbidden": "Do not invoke forbidden call",
        "remediation": "Use safe helper",
    }


def _setup_workspace(tmp_path: Path) -> Tuple[Path, Path]:
    ws_root = tmp_path / "repo"
    rig_dir = ws_root / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "rig.json").write_text(json.dumps({"version": "0.3.4"}, indent=2) + "\n", encoding="utf-8")
    _write_trap_registry(rig_dir, [_sample_trap()])
    return ws_root, rig_dir


def _install_scan_counters(monkeypatch: pytest.MonkeyPatch) -> Dict[str, int]:
    counts = {"secrets": 0, "traps": 0}
    orig_secrets = gate_mod._scan_texts_for_secrets
    orig_traps = gate_mod._scan_texts_for_traps

    def counted_secrets(*args: Any, **kwargs: Any) -> Any:
        counts["secrets"] += 1
        return orig_secrets(*args, **kwargs)

    def counted_traps(*args: Any, **kwargs: Any) -> Any:
        counts["traps"] += 1
        return orig_traps(*args, **kwargs)

    monkeypatch.setattr(gate_mod, "_scan_texts_for_secrets", counted_secrets)
    monkeypatch.setattr(gate_mod, "_scan_texts_for_traps", counted_traps)
    return counts


def test_gate_cache_warm_hit_skips_scanners_and_matches_cold_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Warm hit skips _scan_texts_for_secrets and _scan_texts_for_traps and matches cold violations."""
    ws_root, rig_dir = _setup_workspace(tmp_path)
    (ws_root / "app.py").write_text(
        f'KEY = "{_SYNTH_AWS_SECRET}"\n{_SYNTH_TRAP_CALL}\n',
        encoding="utf-8",
    )
    (ws_root / "clean.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")

    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py", "clean.py"])
    counts = _install_scan_counters(monkeypatch)

    cold = run_gate(rig_dir, mode="changed")
    assert counts == {"secrets": 1, "traps": 1}
    assert cold["ok"] is False
    assert cold["gates"]["secrets"] is False
    assert cold["gates"]["traps"] is False
    assert len(cold["violations"]) == 2
    assert cache_file_path(rig_dir.resolve()).is_file()

    warm = run_gate(rig_dir, mode="changed")
    assert counts == {"secrets": 1, "traps": 1}
    assert warm == cold


def test_gate_cache_content_sha_change_triggers_rescan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Modifying file content (even same byte length) changes SHA-256 and triggers rescan."""
    ws_root, rig_dir = _setup_workspace(tmp_path)
    app_file = ws_root / "app.py"
    safe_same_len = "SAFE_" + "0" * (len(_SYNTH_AWS_ALT) - 5)
    assert len(safe_same_len) == len(_SYNTH_AWS_ALT)
    app_file.write_text(f'VAL = "{safe_same_len}"\n', encoding="utf-8")

    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])
    counts = _install_scan_counters(monkeypatch)

    first = run_gate(rig_dir, mode="changed")
    assert first["ok"] is True
    assert counts == {"secrets": 1, "traps": 1}
    cache_path = cache_file_path(rig_dir.resolve())
    cache_before = json.loads(cache_path.read_text(encoding="utf-8"))
    sha_before = cache_before["entries"]["app.py"]["sha256"]

    # Same-length edit introducing a secret must bust SHA-256 cache without stale poisoning.
    app_file.write_text(f'VAL = "{_SYNTH_AWS_ALT}"\n', encoding="utf-8")
    second = run_gate(rig_dir, mode="changed")
    assert second["ok"] is False
    assert second["gates"]["secrets"] is False
    assert counts == {"secrets": 2, "traps": 2}
    cache_after = json.loads(cache_path.read_text(encoding="utf-8"))
    assert cache_after["entries"]["app.py"]["sha256"] != sha_before


def test_gate_cache_fail_closed_invalidation_on_corrupt_version_registry_and_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Corrupt JSON, wrong version, registry_sha256 change, or config_sha256 change forces rescan."""
    ws_root, rig_dir = _setup_workspace(tmp_path)
    (ws_root / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])
    counts = _install_scan_counters(monkeypatch)

    # 1. Cold seed
    assert run_gate(rig_dir, mode="changed")["ok"] is True
    assert counts == {"secrets": 1, "traps": 1}

    resolved_rig = rig_dir.resolve()
    cache_path = cache_file_path(resolved_rig)
    config_digest = compute_config_digest(
        resolved_rig,
        trap_files=[resolved_rig / "traps.json"],
        baseline_files=(),
        scanners=("secrets:entropy=0", "traps"),
    )

    # 2. Corrupt JSON -> fail-closed {} and rescan
    cache_path.write_text("{corrupt-json", encoding="utf-8")
    assert load_blob_cache(cache_path, config_digest, __version__) == {}
    assert run_gate(rig_dir, mode="changed")["ok"] is True
    assert counts == {"secrets": 2, "traps": 2}

    # 3. Wrong version -> fail-closed {} and rescan
    raw_cache = json.loads(cache_path.read_text(encoding="utf-8"))
    raw_cache["schema_version"] = CACHE_SCHEMA_VERSION + 99
    cache_path.write_text(json.dumps(raw_cache), encoding="utf-8")
    assert load_blob_cache(cache_path, config_digest, __version__) == {}
    assert run_gate(rig_dir, mode="changed")["ok"] is True
    assert counts == {"secrets": 3, "traps": 3}

    # 4. Modified traps.json (registry_sha256 change) -> invalidates cache and detects new trap
    (ws_root / "app.py").write_text("x = 1\nSECOND_TRAP_CALL()\n", encoding="utf-8")
    assert run_gate(rig_dir, mode="changed")["ok"] is True
    assert counts == {"secrets": 4, "traps": 4}
    _write_trap_registry(
        rig_dir,
        [_sample_trap(), _sample_trap("TRAP-TEST-002", r"\bSECOND_TRAP_CALL\(")],
    )
    res_reg = run_gate(rig_dir, mode="changed")
    assert res_reg["ok"] is False
    assert res_reg["gates"]["traps"] is False
    assert counts == {"secrets": 5, "traps": 5}

    # 5. Modified rig.json (config_sha256 change) -> invalidates cache and applies new extra_patterns
    custom_pat = "CUSTOM_LEAK_" + "XYZ"
    (ws_root / "app.py").write_text(f'TOKEN = "{custom_pat}"\n', encoding="utf-8")
    assert run_gate(rig_dir, mode="changed")["ok"] is True
    assert counts == {"secrets": 6, "traps": 6}
    (rig_dir / "rig.json").write_text(
        json.dumps(
            {
                "version": "0.3.4",
                "secrets": {"extra_patterns": [{"pattern": r"CUSTOM_LEAK_[A-Z]+", "description": "Custom leak"}]},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    res_cfg = run_gate(rig_dir, mode="changed")
    assert res_cfg["ok"] is False
    assert res_cfg["gates"]["secrets"] is False
    assert counts == {"secrets": 7, "traps": 7}


def test_gate_cache_prunes_deleted_or_reverted_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deleted or reverted file paths are pruned from gate_blobs_v1.json without rescanning hits."""
    ws_root, rig_dir = _setup_workspace(tmp_path)
    (ws_root / "a.py").write_text("a = 1\n", encoding="utf-8")
    (ws_root / "b.py").write_text("b = 2\n", encoding="utf-8")
    active_paths = ["a.py", "b.py"]
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: list(active_paths))
    counts = _install_scan_counters(monkeypatch)

    assert run_gate(rig_dir, mode="changed")["ok"] is True
    assert counts == {"secrets": 1, "traps": 1}
    cache_path = cache_file_path(rig_dir.resolve())
    cache_first = json.loads(cache_path.read_text(encoding="utf-8"))
    assert set(cache_first["entries"].keys()) == {"a.py", "b.py"}

    # Simulate b.py deleted/reverted while a.py remains unchanged.
    (ws_root / "b.py").unlink()
    active_paths[:] = ["a.py"]
    assert run_gate(rig_dir, mode="changed")["ok"] is True
    assert counts == {"secrets": 1, "traps": 1}
    cache_pruned = json.loads(cache_path.read_text(encoding="utf-8"))
    assert set(cache_pruned["entries"].keys()) == {"a.py"}


def test_gate_cache_symlink_ignored_on_read_and_refused_on_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Symlinked gate_blobs_v1.json is ignored on read and refused on write without overwriting target."""
    ws_root, rig_dir = _setup_workspace(tmp_path)
    app_file = ws_root / "app.py"
    app_file.write_text(f'KEY = "{_SYNTH_AWS_SECRET}"\n', encoding="utf-8")
    resolved_rig = rig_dir.resolve()
    cache_path = cache_file_path(resolved_rig)
    config_digest = compute_config_digest(
        resolved_rig,
        trap_files=[resolved_rig / "traps.json"],
        baseline_files=(),
        scanners=("secrets:entropy=0", "traps"),
    )

    sentinel_payload = {
        "schema_version": CACHE_SCHEMA_VERSION,
        "config_digest": config_digest,
        "tool_version": __version__,
        "entries": {
            "app.py": {
                "sha256": hash_blob_bytes(app_file.read_bytes()),
                "findings": [],
            }
        },
    }
    sentinel_text = json.dumps(sentinel_payload)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(sentinel_text, encoding="utf-8")

    monkeypatch.setattr(gbc, "is_reparse_or_junction", lambda p: Path(p) == cache_path)

    # Direct gate_blob_cache API checks
    assert load_blob_cache(cache_path, config_digest, __version__) == {}
    assert save_blob_cache(cache_path, config_digest, __version__, {"app.py": {"sha256": "0" * 64, "findings": []}}) is False
    assert cache_path.read_text(encoding="utf-8") == sentinel_text

    # Integrated run_gate ignores symlinked cache, runs scanners, and leaves target untouched
    monkeypatch.setattr(gate_mod, "_collect_mode_paths", lambda _ws, _m: ["app.py"])
    counts = _install_scan_counters(monkeypatch)
    report = run_gate(rig_dir, mode="changed")
    assert report["ok"] is False
    assert counts == {"secrets": 1, "traps": 1}
    assert cache_path.read_text(encoding="utf-8") == sentinel_text
