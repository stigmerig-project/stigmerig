"""Hermetic unit tests for Cycle 10 Track B: OTel governance spans and guide sync."""

from __future__ import annotations

import ast
import json
import re
import contextlib
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.db import GENESIS_HASH, StigmeRigDB, estimate_text_tokens  # noqa: E402
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402
from stigmerig.telemetry import TelemetryExporter  # noqa: E402

_SPAN_ID_RE = re.compile(r"^[0-9a-f]{16}$")
_HEX_32_RE = re.compile(r"^[0-9a-f]{32}$")
_ALLOWED_OTLP_VALUE_KEYS = frozenset({"boolValue", "intValue", "doubleValue", "stringValue"})


def _attrs_to_map(attrs: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    return {item["key"]: item["value"] for item in attrs}


def _spans_from_export(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    return payload["resourceSpans"][0]["scopeSpans"][0]["spans"]


def _write_rig_json(rig_dir: Path, payload: Dict[str, Any]) -> None:
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "rig.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _write_rbac_stats(rig_dir: Path, stats: Dict[str, Any]) -> None:
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "mcp_rbac_stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")


def test_mcp_rbac_otel_span_disabled_and_empty_omitted(tmp_path: Path) -> None:
    """When mcp.audit_rbac is false and total RBAC count is 0, stigmerig.mcp_rbac is omitted."""
    rig_dir = tmp_path / ".stigmerig"
    _write_rig_json(rig_dir, {"mcp": {"audit_rbac": False}})
    _write_rbac_stats(
        rig_dir,
        {
            "schema_version": 1,
            "allow": 0,
            "deny": 0,
            "by_tool": {},
            "by_role": {},
            "by_reason": {},
            "updated_at": "2026-12-19T00:00:00Z",
        },
    )
    exporter = TelemetryExporter(StigmeRigDB(rig_dir=rig_dir))

    assert exporter._build_mcp_rbac_otel_span() is None
    exported = exporter.export_otel_genai_spans(include_governance=True)
    names = [s["name"] for s in _spans_from_export(exported)]
    assert "stigmerig.mcp_rbac" not in names


def test_mcp_rbac_otel_span_enabled_populated_primitives_and_no_leak(tmp_path: Path) -> None:
    """Enabled & populated mcp_rbac_stats.json emits primitive-only span and omits sensitive details."""
    rig_dir = tmp_path / ".stigmerig"
    _write_rig_json(rig_dir, {"mcp": {"audit_rbac": True}})

    denied_tool = "forbidden_secret_tool_xyz"
    denied_role = "untrusted_intruder_role"
    secret_arg = "sk-live-secret-arg-do-not-leak-999"
    deny_reason = "role_not_permitted"

    _write_rbac_stats(
        rig_dir,
        {
            "schema_version": 1,
            "allow": 3,
            "deny": 1,
            "by_tool": {
                "stigmerig_guide": {"allow": 3, "deny": 0},
                denied_tool: {"allow": 0, "deny": 1, "secret_hint": secret_arg},
            },
            "by_role": {
                "reader": {"allow": 3, "deny": 0},
                denied_role: {"allow": 0, "deny": 1},
            },
            "by_reason": {
                "allowed": 3,
                deny_reason: 1,
            },
            "updated_at": "2026-12-19T01:02:03Z",
        },
    )

    exporter = TelemetryExporter(StigmeRigDB(rig_dir=rig_dir))
    span = exporter._build_mcp_rbac_otel_span()
    assert span is not None
    assert span["name"] == "stigmerig.mcp_rbac"
    assert _SPAN_ID_RE.fullmatch(span["spanId"])
    assert span["startTime"] == "2026-12-19T01:02:03Z"
    assert span["durationMs"] == 0

    for attr in span["attributes"]:
        val_dict = attr["value"]
        assert isinstance(val_dict, dict)
        assert set(val_dict.keys()).issubset(_ALLOWED_OTLP_VALUE_KEYS)
        assert len(val_dict) == 1

    attr_map = _attrs_to_map(span["attributes"])
    assert set(attr_map.keys()) == {
        "stigmerig.mcp_rbac.enabled",
        "stigmerig.mcp_rbac.allow_count",
        "stigmerig.mcp_rbac.deny_count",
        "stigmerig.mcp_rbac.total_count",
        "stigmerig.mcp_rbac.deny_rate",
        "stigmerig.mcp_rbac.status",
    }
    assert attr_map["stigmerig.mcp_rbac.enabled"] == {"boolValue": True}
    assert attr_map["stigmerig.mcp_rbac.allow_count"] == {"intValue": 3}
    assert attr_map["stigmerig.mcp_rbac.deny_count"] == {"intValue": 1}
    assert attr_map["stigmerig.mcp_rbac.total_count"] == {"intValue": 4}
    assert attr_map["stigmerig.mcp_rbac.deny_rate"] == {"doubleValue": 0.25}
    assert attr_map["stigmerig.mcp_rbac.status"] == {"stringValue": "enabled"}

    exported = exporter.export_otel_genai_spans(include_governance=True)
    serialized = json.dumps(exported)
    assert "stigmerig.mcp_rbac" in serialized
    for forbidden in (denied_tool, denied_role, deny_reason, secret_arg):
        assert forbidden not in serialized


def test_audit_chain_otel_span_missing_db_omitted(tmp_path: Path) -> None:
    """Missing audit.db omits stigmerig.audit_chain cleanly without creating audit.db."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    rig = StigmeRigDB(rig_dir=rig_dir)
    exporter = TelemetryExporter(rig)

    assert not rig.audit_db_path.exists()
    assert exporter._build_audit_chain_otel_span() is None
    exported = exporter.export_otel_genai_spans(include_governance=True)
    assert _spans_from_export(exported) == []
    assert not rig.audit_db_path.exists()


def test_audit_chain_otel_span_valid_and_tampered(tmp_path: Path) -> None:
    """Valid audit.db emits valid status/prefix; tampered audit.db emits ok=False and status=broken."""
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.create_task("TSK-OTEL-1", "Audited work")
    rig.log_audit("TSK-OTEL-1", "verify_step", "verifier-1", "ok", "clean")

    expected_detail = rig.verify_audit_chain_detailed()
    assert expected_detail["ok"] is True
    assert expected_detail["entries"] == 2
    assert expected_detail["merkle_root"] != GENESIS_HASH

    exporter = TelemetryExporter(rig)
    valid_span = exporter._build_audit_chain_otel_span()
    assert valid_span is not None
    assert valid_span["name"] == "stigmerig.audit_chain"
    assert _SPAN_ID_RE.fullmatch(valid_span["spanId"])

    valid_attrs = _attrs_to_map(valid_span["attributes"])
    assert valid_attrs["stigmerig.audit_chain.ok"] == {"boolValue": True}
    assert valid_attrs["stigmerig.audit_chain.entries"] == {"intValue": 2}
    prefix = valid_attrs["stigmerig.audit_chain.merkle_root_prefix"]["stringValue"]
    assert len(prefix) == 32
    assert _HEX_32_RE.fullmatch(prefix)
    assert prefix == expected_detail["merkle_root"][:32]
    assert valid_attrs["stigmerig.audit_chain.status"] == {"stringValue": "valid"}

    # Tamper directly with audit_log row 1 to break the hash chain.
    with contextlib.closing(sqlite3.connect(str(rig.audit_db_path))) as conn:
        with conn:
            conn.execute("DROP TRIGGER IF EXISTS prevent_audit_update")
            conn.execute("UPDATE audit_log SET action = 'tampered_action' WHERE id = 1")
            conn.commit()

    broken_exported = exporter.export_otel_genai_spans(include_governance=True)
    broken_spans = [s for s in _spans_from_export(broken_exported) if s["name"] == "stigmerig.audit_chain"]
    assert len(broken_spans) == 1
    broken_attrs = _attrs_to_map(broken_spans[0]["attributes"])
    assert broken_attrs["stigmerig.audit_chain.ok"] == {"boolValue": False}
    assert broken_attrs["stigmerig.audit_chain.status"] == {"stringValue": "broken"}
    assert len(broken_attrs["stigmerig.audit_chain.merkle_root_prefix"]["stringValue"]) == 32


def test_export_otel_genai_spans_disjoint_hex_span_ids(tmp_path: Path) -> None:
    """Combined task_usage + mcp_rbac + audit_chain spans all have unique 16-char lowercase hex spanIds."""
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    _write_rig_json(rig.rig_dir, {"mcp": {"audit_rbac": True}})
    _write_rbac_stats(
        rig.rig_dir,
        {
            "schema_version": 1,
            "allow": 5,
            "deny": 2,
            "by_tool": {"stigmerig_task_create": {"allow": 0, "deny": 2}},
            "by_role": {"reader": {"allow": 5, "deny": 2}},
            "by_reason": {"allowed": 5, "role_not_permitted": 2},
            "updated_at": "2026-12-19T02:00:00Z",
        },
    )
    rig.create_task("EPIC-10", "Governance epic")
    rig.create_task("TSK-10A", "Child A", parent_id="EPIC-10")
    rig.record_task_usage("TSK-10A", "claim", {"tokens_in": 10, "tokens_out": 5})
    rig.record_task_usage("TSK-10A", "done", {"tokens_in": 50, "tokens_out": 20})

    exported = TelemetryExporter(rig).export_otel_genai_spans(include_governance=True)
    spans = _spans_from_export(exported)
    names = [s["name"] for s in spans]
    assert "stigmerig.claim" in names
    assert "stigmerig.done" in names
    assert "stigmerig.mcp_rbac" in names
    assert "stigmerig.audit_chain" in names
    assert len(spans) == 4

    span_ids = [s["spanId"] for s in spans]
    for sid in span_ids:
        assert isinstance(sid, str)
        assert _SPAN_ID_RE.fullmatch(sid)
    assert len(set(span_ids)) == len(span_ids)


def test_telemetry_import_does_not_import_mcp_modules() -> None:
    """Importing stigmerig.telemetry in isolation never imports mcp_server or mcp_guard."""
    telemetry_path = SRC_DIR / "stigmerig" / "telemetry.py"
    tree = ast.parse(telemetry_path.read_text(encoding="utf-8"), filename=str(telemetry_path))
    imported_targets: List[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported_targets.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_targets.append(node.module)
    for mod in imported_targets:
        assert "mcp_server" not in mod
        assert "mcp_guard" not in mod

    script = (
        "import sys, json; "
        f"sys.path.insert(0, {str(SRC_DIR)!r}); "
        "import stigmerig.telemetry; "
        "loaded = sorted(m for m in sys.modules if 'mcp_server' in m or 'mcp_guard' in m); "
        "print(json.dumps(loaded))"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(proc.stdout.strip()) == []


def test_guide_topics_sync_and_l1_token_budget(tmp_path: Path) -> None:
    """L1 guide stays <= 250 tokens and GUIDE_TOPICS exposes --witness, --raw, and /api/policy."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    l1_text = render_guide(rig_dir=rig_dir, tier="L1")

    assert estimate_text_tokens(l1_text)["estimated_tokens_composite"] <= 250
    assert len(l1_text) / 4.0 <= 250
    assert len(l1_text.split()) <= 250

    audit_spec = GUIDE_TOPICS["audit"]
    assert "--witness" in audit_spec["flags"]
    assert any("--witness" in cmd for cmd in audit_spec["commands"])
    assert "--witness" in render_guide(rig_dir=rig_dir, topic="audit")

    telemetry_spec = GUIDE_TOPICS["telemetry"]
    assert "--raw" in telemetry_spec["flags"]
    assert "--raw" in render_guide(rig_dir=rig_dir, topic="telemetry")

    ui_spec = GUIDE_TOPICS["ui"]
    assert "/api/policy" in ui_spec["summary"]
    assert "/api/policy" in render_guide(rig_dir=rig_dir, topic="ui")
