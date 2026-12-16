"""Unit tests for stat-keyed load_rig_config caching and O(1) seed_starter_traps indexing."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import traps_config  # noqa: E402
from stigmerig.traps_config import load_rig_config  # noqa: E402
from stigmerig.traps_engine import dismiss_trap, seed_starter_traps  # noqa: E402


def test_load_rig_config_cache_hit_invalidation_and_mutation_isolation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stat-keyed cache avoids repeat disk reads, invalidates on update, and returns deep copies."""
    traps_config._RIG_CONFIG_CACHE.clear()
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    rig_json = rig_dir / "rig.json"
    rig_json.write_text(
        json.dumps({"scan": {"exclude_dirs": ["build"]}, "control_bands": {"exec_seconds": {"min_samples": 12}}}),
        encoding="utf-8",
    )

    read_calls = 0
    orig_read_text = Path.read_text

    def _counting_read_text(self: Path, *args: object, **kwargs: object) -> str:
        nonlocal read_calls
        if self.resolve() == rig_json.resolve():
            read_calls += 1
        return orig_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "read_text", _counting_read_text)

    first = load_rig_config(rig_dir)
    first["scan"]["exclude_dirs"] = ("mutated",)
    first["control_bands"]["exec_seconds"]["min_samples"] = 999

    second = load_rig_config(rig_dir)
    assert read_calls == 1
    assert second["scan"]["exclude_dirs"] == ("build",)
    assert second["control_bands"]["exec_seconds"]["min_samples"] == 12

    rig_json.write_text(
        json.dumps({"scan": {"exclude_dirs": ["dist", "tmp"]}, "control_bands": {"exec_seconds": {"min_samples": 20}}}),
        encoding="utf-8",
    )
    st = rig_json.stat()
    os.utime(rig_json, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

    third = load_rig_config(rig_dir)
    assert read_calls == 2
    assert third["scan"]["exclude_dirs"] == ("dist", "tmp")
    assert third["control_bands"]["exec_seconds"]["min_samples"] == 20


def test_seed_starter_traps_dict_index_idempotent_and_respects_dismissed(tmp_path: Path) -> None:
    """Indexed seeding stays idempotent and does not re-add a dismissed starter trap ID."""
    reg_path = tmp_path / ".stigmerig" / "traps.json"
    reg_path.parent.mkdir(parents=True)

    seeded_first = seed_starter_traps(reg_path, pack="python", status="promoted")
    assert len(seeded_first) >= 2
    first_id = seeded_first[0]["trap_id"]

    assert dismiss_trap(first_id, reason="no longer needed", registry_path=reg_path)
    seeded_second = seed_starter_traps(reg_path, pack="python", status="promoted")
    assert len(seeded_second) == len(seeded_first)

    raw = json.loads(reg_path.read_text(encoding="utf-8"))
    matching = [entry for entry in raw["traps"] if entry.get("trap_id") == first_id]
    assert len(matching) == 1
    assert matching[0]["status"] == "dismissed"
