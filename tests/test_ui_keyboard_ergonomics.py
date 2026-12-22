"""Red-first tests for Cycle 4 keyboard-first UI ergonomics and zero-innerHTML invariants."""

from __future__ import annotations

import re
from pathlib import Path

UI_DIR = Path(__file__).resolve().parents[1] / "src" / "stigmerig" / "ui"


def _strip_js_comments(src: str) -> str:
    no_block = re.sub(r"/\*[\s\S]*?\*/", "", src)
    return re.sub(r"//.*", "", no_block)


def test_ui_js_has_zero_html_injection_sinks() -> None:
    """All bundled UI JS files contain zero innerHTML, outerHTML, or insertAdjacentHTML calls."""
    forbidden = ("innerHTML", "outerHTML", "insertAdjacentHTML")
    js_files = sorted(UI_DIR.glob("*.js"))
    assert js_files
    for js_file in js_files:
        code = _strip_js_comments(js_file.read_text(encoding="utf-8"))
        for sink in forbidden:
            assert sink not in code, f"Forbidden DOM sink {sink!r} found in {js_file.name}"


def test_index_html_declares_shortcuts_dialog_and_footer_hint() -> None:
    """index.html provides an accessible #shortcuts-overlay dialog and subtle footer '?' hint."""
    html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    assert 'id="shortcuts-overlay"' in html
    assert 'id="shortcuts-body"' in html
    assert 'id="shortcuts-close"' in html
    assert 'role="dialog"' in html
    assert 'aria-modal="true"' in html
    assert 'aria-label="Keyboard Shortcuts"' in html
    assert ">?<" in html


def test_inspector_js_has_editable_guard_view_shortcuts_and_palette_actions() -> None:
    """inspector.js guards editable targets, binds 1-5 & ?, and lists all 5 views + shortcuts in palette."""
    js = (UI_DIR / "inspector.js").read_text(encoding="utf-8")
    for token in ("'INPUT'", "'TEXTAREA'", "'SELECT'", "isContentEditable"):
        assert token in js, f"Missing editable-target guard {token} in inspector.js"
    for btn_id in (
        "btn-view-tasks",
        "btn-view-epics",
        "btn-view-needs-you",
        "btn-view-press",
        "btn-view-compliance",
    ):
        assert btn_id in js, f"Missing view shortcut target {btn_id} in inspector.js"
    assert "e.key === '?'" in js or 'e.key === "?"' in js
    assert "Keyboard Shortcuts" in js
    for label in ("View: Tasks", "View: Epics", "View: Needs You", "View: Press", "View: Compliance"):
        assert label in js, f"Missing palette action {label!r} in inspector.js"


def test_style_css_shortcuts_uses_oklch_tokens_and_reduced_motion() -> None:
    """New shortcuts styling avoids raw hex colors and respects prefers-reduced-motion."""
    css = (UI_DIR / "style.css").read_text(encoding="utf-8")
    assert ".shortcuts-dialog" in css
    assert ".shortcut-group" in css
    assert ".shortcut-row" in css
    assert "prefers-reduced-motion" in css
    # Ensure no raw hex color codes inside shortcut rules.
    block_match = re.search(r"\.shortcuts-dialog[\s\S]*", css)
    assert block_match is not None
    shortcut_css = block_match.group(0)
    assert re.search(r"#[0-9a-fA-F]{3,8}\b", shortcut_css) is None, "Raw hex color found in shortcuts CSS"
