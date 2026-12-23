"""Tests for clean bordered header buttons and unified Back navigation ergonomics."""

from __future__ import annotations

from pathlib import Path
import re

UI_DIR = Path(__file__).resolve().parents[1] / "src" / "stigmerig" / "ui"


def test_header_tabs_omit_leading_numbers_and_use_explicit_borders() -> None:
    shell_js = (UI_DIR / "shell.js").read_text(encoding="utf-8")
    css = (UI_DIR / "style.css").read_text(encoding="utf-8")

    # Leading shortcut digit removed from visible tab label; kept in title/aria-label
    assert "text: tab.label" in shell_js
    assert "text: `${tab.key} ${tab.label}`" not in shell_js
    assert "Shortcut: ${tab.key}" in shell_js
    assert "aria-current" in shell_js

    # Explicit visible border on inactive .sr-tab buttons (zero transparent default border)
    m = re.search(r"\.sr-tab\s*\{([^}]+)\}", css)
    assert m is not None
    tab_block = m.group(1)
    assert "border: 1px solid var(--border-strong);" in tab_block
    assert "background: var(--bg-card);" in tab_block
    assert "transparent" not in tab_block
    assert re.search(r"#[0-9a-fA-F]{3,8}\b", css) is None


def test_shell_and_press_provide_unified_back_history_and_breadcrumbs() -> None:
    shell_js = (UI_DIR / "shell.js").read_text(encoding="utf-8")
    press_js = (UI_DIR / "views" / "press_view.js").read_text(encoding="utf-8")
    tasks_js = (UI_DIR / "views" / "tasks_view.js").read_text(encoding="utf-8")

    for tok in ("function _goBack()", "id: 'btn-nav-back'", "'popstate'", "ev.altKey && ev.key === 'ArrowLeft'", "pushSubView", "preserveHistory !== true", "clearHistory"):
        assert tok in shell_js, f"Missing {tok} in shell.js"

    for tok in ("_renderBreadcrumb", "_renderBackActions", "parentEpicId", "restore:", "getLabel:", "reset:", "ctx.clearHistory()"):
        assert tok in press_js, f"Missing {tok} in press_view.js"

    assert "id: 'btn-clear-filter'" in tasks_js
    assert "restore:" in tasks_js
    assert "for (const j of press.journals)" in press_js
