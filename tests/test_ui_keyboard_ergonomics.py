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
    """shell.js renders accessible Command Palette dialog and footer shortcut hints."""
    shell_js = (UI_DIR / "shell.js").read_text(encoding="utf-8")
    assert "Command Palette" in shell_js
    assert "role: 'dialog'" in shell_js
    assert "Ctrl+K palette" in shell_js
    assert "1-5 views" in shell_js


def test_inspector_js_has_editable_guard_view_shortcuts_and_palette_actions() -> None:
    """shell.js and tasks_view.js guard editable targets, bind 1-5/D/T/J/K/A/R/C, and list all 5 views."""
    shell_js = (UI_DIR / "shell.js").read_text(encoding="utf-8")
    tasks_js = (UI_DIR / "views" / "tasks_view.js").read_text(encoding="utf-8")
    for token in ("'input'", "'textarea'", "'select'", "isContentEditable"):
        assert token in shell_js, f"Missing editable-target guard {token} in shell.js"
    for tab_id in ("exceptions", "tasks", "topology", "press", "audit"):
        assert f"id: '{tab_id}'" in shell_js, f"Missing view {tab_id} in shell.js"
    assert "Density" in shell_js and "Theme" in shell_js
    for key_tok in ("'j'", "'k'", "'a'", "'r'", "'c'"):
        assert key_tok in tasks_js


def test_style_css_shortcuts_uses_oklch_tokens_and_reduced_motion() -> None:
    """style.css uses zero raw hex colors, defines density vars, and respects prefers-reduced-motion."""
    css = (UI_DIR / "style.css").read_text(encoding="utf-8")
    assert 'data-density="compact"' in css
    assert 'data-density="roomy"' in css
    assert "prefers-reduced-motion" in css
    assert re.search(r"#[0-9a-fA-F]{3,8}\b", css) is None, "Raw hex color found in style.css"
