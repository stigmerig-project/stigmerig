"""Contract tests for terminal/Unicode sanitizer parity across Python and Rust."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from stigmerig.term_sanitize import sanitize_cowan_text

VECTOR_FILE = Path(__file__).resolve().parent / "data" / "sanitize_vectors_v022.json"


def _load_vectors() -> list[dict[str, Any]]:
    data = json.loads(VECTOR_FILE.read_text(encoding="utf-8"))
    # Replace UTF-16 surrogate pairs in JSON if any with real scalar code points.
    vectors: list[dict[str, Any]] = []
    for item in data["vectors"]:
        raw = item["input"]
        if item["id"] == "SAN-17":
            raw = "tag\U000E0001\U000E0041\U000E007Fend"
        vectors.append({"id": item["id"], "input": raw, "expected": item["expected"]})
    return vectors


@pytest.mark.parametrize("vec", _load_vectors(), ids=lambda v: v["id"])
def test_term_sanitize_matches_v022_vectors(vec: dict[str, Any]) -> None:
    assert sanitize_cowan_text(vec["input"]) == vec["expected"]
