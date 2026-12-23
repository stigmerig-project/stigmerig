"""Hermetic UI clarity contract tests for StigmeRig (TSK-SC-401)."""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess

import pytest

UI_DIR = Path(__file__).resolve().parents[1] / "src" / "stigmerig" / "ui"


def test_ui_static_safedom_security() -> None:
    bad_tokens = ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML")
    js_files = sorted(UI_DIR.rglob("*.js"))
    assert js_files, "Expected JavaScript files under src/stigmerig/ui/"
    for js_path in js_files:
        raw = js_path.read_text(encoding="utf-8")
        for token in bad_tokens:
            assert token not in raw, f"{token} found in {js_path}"


def test_ui_token_only_css() -> None:
    css = (UI_DIR / "style.css").read_text(encoding="utf-8")
    matches = re.findall(r"#[0-9a-fA-F]{3,8}\b", css)
    assert not matches, f"Raw hex color literals found in style.css: {matches}"


def test_plugin_contract_exports_and_activity_state() -> None:
    node = shutil.which("node")
    if not node:
        pytest.skip("node executable not available")
    script = (
        "const m = await import('./src/stigmerig/ui/shared/plugin_contract.js');"
        "const keys = Object.keys(m).sort().join(',');"
        "if (keys !== 'DataStore,DensityBridge,SafeDOM,ThemeBridge,ViewRegistry,WidgetRegistry') process.exit(2);"
        "const s = new m.DataStore();"
        "if (!Array.isArray(s.state.activity)) process.exit(3);"
        "if (typeof s.fetchActivity !== 'function') process.exit(4);"
    )
    proc = subprocess.run(
        [node, "--input-type=module", "-e", script],
        cwd=str(UI_DIR.parents[2]),
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"Node ESM check failed (rc={proc.returncode}): {proc.stderr}"


def test_exceptions_view_contract() -> None:
    src = (UI_DIR / "views" / "exceptions_view.js").read_text(encoding="utf-8")
    assert "STALLED_AFTER_SEC = 3600" in src
    assert "function _renderFleetHeadline(" in src
    assert "sr-headline" in src


def test_press_view_contract() -> None:
    src = (UI_DIR / "views" / "press_view.js").read_text(encoding="utf-8")
    assert "function _renderSinceYesterday(" in src
    assert "function _renderAtRiskBanner(" in src
    assert "AT RISK" in src
    assert "sr-kpi-strip" in src
    assert "sr-at-risk" in src


def test_tasks_view_contract() -> None:
    src = (UI_DIR / "views" / "tasks_view.js").read_text(encoding="utf-8")
    assert "function _renderHandoffBlock(" in src
    assert "WHO ASKED WHOM" in src
    assert "WAIT TIME" in src
    assert "sr-wait-bar" in src
    assert "sr-wait-fill" in src


def test_topology_view_contract() -> None:
    src = (UI_DIR / "views" / "topology_view.js").read_text(encoding="utf-8")
    for token in (
        "Live Matrix",
        "Wave DAG",
        "sr-toggle-group",
        "sr-matrix",
        "sr-feed",
        "sr-scrubber",
        "slice().reverse()",
    ):
        assert token in src, f"Missing {token!r} in topology_view.js"
