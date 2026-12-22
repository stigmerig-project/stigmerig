"""Red-first tests for v0.10.0 release flags in guide.py and SOLO_TO_ENTERPRISE.md (A3.3)."""

from __future__ import annotations

import json
from pathlib import Path

from stigmerig import cli
from stigmerig.guide import GUIDE_TOPICS


def test_guide_l2_topics_include_v010_release_flags() -> None:
    assert "--ci-record" in GUIDE_TOPICS["gate"]["flags"]
    assert "--ci-watch" in GUIDE_TOPICS["gate"]["flags"]
    assert "--check-python-compat" in GUIDE_TOPICS["doctor"]["flags"]
    assert any("manifest" in c for c in GUIDE_TOPICS["version"]["commands"])


def test_guide_l1_json_stays_under_8192_bytes(capsys) -> None:
    capsys.readouterr()
    rc = cli.main(["guide", "--tier", "L1", "--json"])
    assert rc == 0
    raw = capsys.readouterr().out.encode("utf-8")
    assert len(raw) < 8192


def test_solo_to_enterprise_mentions_v010_flags() -> None:
    doc = Path(__file__).resolve().parents[1] / "docs" / "SOLO_TO_ENTERPRISE.md"
    txt = doc.read_text(encoding="utf-8")
    for token in ("--ci-record", "--ci-watch", "--check-python-compat", "version manifest"):
        assert token in txt, f"missing {token} in SOLO_TO_ENTERPRISE.md"
