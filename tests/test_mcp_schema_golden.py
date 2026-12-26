"""Golden schema snapshot regression tests for StigmeRig MCP v0.15.0 surfaces."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from stigmerig.mcp_companion import COMPANION_APP_URI, list_companion_tool_definitions
from stigmerig.mcp_guard import GuardConfig
from stigmerig.mcp_server import handle_jsonrpc_message
from stigmerig.mcp_tools import list_compact_tool_definitions, list_tool_definitions

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "mcp_schema_golden_v015.json"


def _load_golden() -> dict[str, Any]:
    """Load the frozen v0.15.0 MCP golden schema fixture."""
    assert FIXTURE_PATH.is_file(), f"Missing golden fixture: {FIXTURE_PATH}"
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _make_config(tmp_path: Path) -> GuardConfig:
    """Create a hermetic GuardConfig rooted at tmp_path with unrestricted tool access."""
    return GuardConfig(
        root=tmp_path.resolve(),
        allowed_rigs=frozenset(),
        blocked_dirs=frozenset(),
    )


def test_golden_fixture_metadata_and_counts() -> None:
    """Golden fixture exists and pins v0.15.0 full (41) and compact (4) tool counts."""
    golden = _load_golden()
    assert golden["version"] == "0.15.0"
    assert isinstance(golden["full"], list)
    assert isinstance(golden["compact"], list)
    assert len(golden["full"]) == 41
    assert len(golden["compact"]) == 4


def test_full_surface_matches_golden_snapshot() -> None:
    """Full MCP tool definitions plus companion tools match golden['full'] exactly."""
    golden = _load_golden()
    actual_full = list_tool_definitions() + list_companion_tool_definitions()
    assert len(actual_full) == 41
    assert actual_full == golden["full"]


def test_compact_surface_matches_golden_snapshot() -> None:
    """Compact 4-router MCP tool definitions match golden['compact'] exactly."""
    golden = _load_golden()
    actual_compact = list_compact_tool_definitions()
    assert len(actual_compact) == 4
    assert actual_compact == golden["compact"]


def test_companion_tool_sep1865_metadata_preserved() -> None:
    """open_stigmerig_companion preserves title and SEP-1865 UI metadata."""
    golden = _load_golden()
    by_name = {tool["name"]: tool for tool in golden["full"]}
    companion = by_name["open_stigmerig_companion"]
    assert companion["title"] == "StigmeRig Companion"
    meta = companion["_meta"]
    assert meta["ui"]["resourceUri"] == COMPANION_APP_URI
    assert meta["ui"]["resourceUri"] == "ui://stigmerig/companion.html"
    assert "com.google.antigravity/ui" in meta
    assert isinstance(meta["com.google.antigravity/ui"], dict)
    assert meta["com.google.antigravity/ui"]


@pytest.mark.parametrize("surface", ["full", "compact"])
def test_jsonrpc_tools_list_matches_golden(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    surface: str,
) -> None:
    """JSON-RPC tools/list in full and compact surfaces matches the golden snapshot."""
    monkeypatch.delenv("STIGMERIG_MCP_ROLE", raising=False)
    golden = _load_golden()
    import dataclasses
    from stigmerig.capabilities import build_canonical_role_presets
    config = dataclasses.replace(_make_config(tmp_path), allowed_tools=build_canonical_role_presets()['admin'], audit_rbac=False)
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    resp = handle_jsonrpc_message(
        req,
        config,
        session_id="test-golden",
        surface=surface,
    )
    assert resp is not None
    assert "result" in resp
    assert resp["result"]["tools"] == golden[surface]
