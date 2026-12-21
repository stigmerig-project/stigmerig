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


def test_read_regular_nonlink_json_value_accepts_dict_and_list(tmp_path: Path) -> None:
    d_path = tmp_path / "obj.json"
    d_path.write_text('{"a": 1}', encoding="utf-8")
    l_path = tmp_path / "arr.json"
    l_path.write_text("[1, 2, 3]", encoding="utf-8")
    assert safe_io.read_regular_nonlink_json_value(d_path) == {"a": 1}
    assert safe_io.read_regular_nonlink_json_value(l_path) == [1, 2, 3]


def test_read_regular_nonlink_json_value_rejects_primitives_and_unsafe(tmp_path: Path) -> None:
    for raw in ('"str"', "123", "true", "null"):
        p = tmp_path / "prim.json"
        p.write_text(raw, encoding="utf-8")
        with pytest.raises(ValueError):
            safe_io.read_regular_nonlink_json_value(p)
    big = tmp_path / "big.json"
    big.write_text("[" + "1," * 50 + "1]", encoding="utf-8")
    with pytest.raises(ValueError):
        safe_io.read_regular_nonlink_json_value(big, max_bytes=32)
    with patch.object(safe_io, "is_reparse_or_junction", return_value=True):
        with pytest.raises(ValueError):
            safe_io.read_regular_nonlink_json_value(big)
    with patch("json.loads", side_effect=OverflowError("overflow")):
        with pytest.raises(ValueError):
            safe_io.read_regular_nonlink_json_value(big)


def test_mcp_server_removes_duplicate_is_link_safe() -> None:
    from stigmerig import mcp_server

    assert not hasattr(mcp_server, "_is_link_safe")
    assert mcp_server.is_reparse_or_junction is safe_io.is_reparse_or_junction


def test_no_raw_json_loads_read_text_in_t1_modules() -> None:
    import re

    src_dir = Path(__file__).resolve().parents[1] / "src" / "stigmerig"
    modules = (
        "cli_dispatch.py", "db.py", "db_helpers.py", "gate.py", "guide.py",
        "mcp_guard.py", "mcp_server.py", "pushback.py", "skills_installer.py",
        "traps_cache.py", "traps_cli.py", "traps_engine.py", "traps_freshness.py",
        "traps_receipt.py", "ui_actions.py", "ui_lifecycle.py",
    )
    pat = re.compile(r"json\.loads\([^\n]*\.read_text\(")
    hits = [
        f"{m}:{i}"
        for m in modules
        for i, line in enumerate((src_dir / m).read_text(encoding="utf-8").splitlines(), 1)
        if pat.search(line)
    ]
    assert hits == [], f"Remaining raw json.loads(read_text) sites: {hits}"
