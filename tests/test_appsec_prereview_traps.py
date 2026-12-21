"""Red-First trap fixture proof for StigmeRig appsec and pre-review traps."""

from __future__ import annotations

import json
import re
from pathlib import Path

STIG_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_IDS = {
    "TRAP-APP-001": "promoted",
    "TRAP-APP-002": "promoted",
    "TRAP-APP-003": "promoted",
    "TRAP-APP-004": "promoted",
    "TRAP-STIG-003": "promoted",
    "TRAP-STIG-004": "promoted",
    "TRAP-STIG-005": "promoted",
}


def _active_registries() -> list[str]:
    registries = ["stigmerig.traps.json"]
    if (STIG_ROOT / ".stigmerig/traps.json").is_file():
        registries.append(".stigmerig/traps.json")
    return registries


def _load_traps(path: Path) -> dict[str, dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {str(t.get("trap_id") or t.get("id")): t for t in data.get("traps", [])}


def test_both_registries_carry_expected_traps_and_statuses() -> None:
    for rel in _active_registries():
        traps = _load_traps(STIG_ROOT / rel)
        for tid, status in EXPECTED_IDS.items():
            assert tid in traps, f"{tid} missing from {rel}"
            assert traps[tid]["status"] == status, f"{tid} in {rel} has status {traps[tid]['status']}"
            if rel.startswith(".stigmerig"):
                assert traps[tid].get("id") == tid
        assert "!src/stigmerig/traps_packs.py" in traps["TRAP-APP-001"].get("target_globs", [])


def test_all_trap_positive_and_negative_fixtures_match_contract() -> None:
    for rel in _active_registries():
        traps = _load_traps(STIG_ROOT / rel)
        for tid in EXPECTED_IDS:
            entry = traps[tid]
            flags = re.MULTILINE if entry.get("match_mode") == "multiline" else 0
            rx = re.compile(entry["trigger_pattern"], flags)
            fx = entry["fixtures"]
            assert rx.search(fx["positive"]) is not None, f"{tid} positive fixture failed in {rel}"
            assert rx.search(fx["negative"]) is None, f"{tid} negative fixture matched in {rel}"
