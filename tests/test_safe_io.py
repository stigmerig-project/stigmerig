"""Red-First tests for stigmerig.safe_io pure-stdlib leaf helper."""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from stigmerig import safe_io


def test_read_regular_nonlink_json_happy_path(tmp_path: Path) -> None:
    p = tmp_path / "rig.json"
    p.write_text(json.dumps({"version": "0.6.0", "ok": True}), encoding="utf-8")
    assert safe_io.read_regular_nonlink_json(p) == {"version": "0.6.0", "ok": True}


def test_read_regular_nonlink_json_rejects_oversized_and_deep_json(tmp_path: Path) -> None:
    big = tmp_path / "big.json"
    big.write_text('{"k": "' + ("a" * 200) + '"}', encoding="utf-8")
    with pytest.raises(ValueError):
        safe_io.read_regular_nonlink_json(big, max_bytes=64)

    deep = tmp_path / "deep.json"
    deep.write_text("[" * 1200 + "0" + "]" * 1200, encoding="utf-8")
    with pytest.raises(ValueError):
        safe_io.read_regular_nonlink_json(deep)


def test_read_regular_nonlink_json_rejects_non_dict_and_reparse_link(tmp_path: Path) -> None:
    arr = tmp_path / "arr.json"
    arr.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(ValueError):
        safe_io.read_regular_nonlink_json(arr)

    target = tmp_path / "rig.json"
    target.write_text('{"ok": true}', encoding="utf-8")
    with patch.object(safe_io, "is_reparse_or_junction", return_value=True):
        with pytest.raises(ValueError, match="link|junction|reparse"):
            safe_io.read_regular_nonlink_json(target)


def test_read_regular_nonlink_json_checks_raw_path_before_resolve(tmp_path: Path) -> None:
    target = tmp_path / "sub" / "rig.json"
    target.parent.mkdir()
    target.write_text('{"ok": true}', encoding="utf-8")
    events: list[str] = []
    orig_link = safe_io.is_reparse_or_junction
    orig_resolve = Path.resolve

    def _spy_link(p: Path) -> bool:
        events.append("link")
        return orig_link(p)

    def _spy_resolve(self: Path, *args, **kwargs) -> Path:
        events.append("resolve")
        return orig_resolve(self, *args, **kwargs)

    with patch.object(safe_io, "is_reparse_or_junction", side_effect=_spy_link):
        with patch.object(Path, "resolve", _spy_resolve):
            safe_io.read_regular_nonlink_json(target)

    assert "link" in events
    if "resolve" in events:
        assert events.index("link") < events.index("resolve")


def test_read_regular_nonlink_json_windows_safe_flags_and_overflow(tmp_path: Path) -> None:
    p = tmp_path / "cfg.json"
    p.write_text('{"ok": true}', encoding="utf-8")
    with patch("os.O_NOFOLLOW", create=True, new=0):
        with patch("os.O_NONBLOCK", create=True, new=0):
            assert safe_io.read_regular_nonlink_json(p) == {"ok": True}

    def _raise_overflow(*args, **kwargs):
        raise OverflowError("huge int")

    with patch("json.loads", side_effect=_raise_overflow):
        with pytest.raises(ValueError):
            safe_io.read_regular_nonlink_json(p)


def test_has_ancestor_reparse_link_detects_parent(tmp_path: Path) -> None:
    nested = tmp_path / "a" / "b" / "rig.json"
    nested.parent.mkdir(parents=True)
    nested.write_text("{}", encoding="utf-8")
    real_parent = nested.parent.parent

    with patch.object(safe_io, "is_reparse_or_junction", side_effect=lambda p: Path(p) == real_parent):
        assert safe_io.has_ancestor_reparse_link(nested) is True
