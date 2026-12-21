"""Hermetic unit tests for MCP RBAC telemetry helpers, CLI, UI summary scalars, and deny badge invariants."""

from __future__ import annotations

import json
import os
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.mcp_guard import load_guard_config  # noqa: E402
from stigmerig.mcp_server import handle_jsonrpc_message  # noqa: E402
from stigmerig.telemetry import (  # noqa: E402
    TelemetryExporter,
    format_mcp_rbac_text,
    summarize_mcp_rbac_dir,
)
from stigmerig.ui_actions import build_telemetry_summary  # noqa: E402

UI_DIR = SRC_DIR / "stigmerig" / "ui"


def _write_rig_files(
    rig_dir: Path,
    *,
    mcp_cfg: dict[str, Any] | None = None,
    stats_payload: Any = None,
    raw_stats: str | None = None,
    raw_cfg: str | None = None,
) -> Path:
    rig_dir.mkdir(parents=True, exist_ok=True)
    if raw_cfg is not None:
        (rig_dir / "rig.json").write_text(raw_cfg, encoding="utf-8")
    elif mcp_cfg is not None:
        (rig_dir / "rig.json").write_text(json.dumps({"mcp": mcp_cfg}), encoding="utf-8")
    if raw_stats is not None:
        (rig_dir / "mcp_rbac_stats.json").write_text(raw_stats, encoding="utf-8")
    elif stats_payload is not None:
        (rig_dir / "mcp_rbac_stats.json").write_text(json.dumps(stats_payload), encoding="utf-8")
    return rig_dir


def _expected_zero_summary(*, enabled: bool = False) -> dict[str, Any]:
    return {
        "enabled": enabled,
        "allow": 0,
        "deny": 0,
        "total": 0,
        "deny_rate": 0.0,
        "top_denied_tools": [],
        "top_denied_roles": [],
        "top_deny_reasons": [],
        "updated_at": None,
    }


def _expected_zero_metrics(*, enabled: bool = False) -> dict[str, Any]:
    return {
        "enabled": enabled,
        "allow": 0,
        "deny": 0,
        "by_tool": {},
        "by_role": {},
        "by_reason": {},
    }


def _strip_js_comments(source: str) -> str:
    no_block = re.sub(r"/\*[\s\S]*?\*/", "", source)
    return re.sub(r"//[^\n]*", "", no_block)


def _extract_js_function_body(source: str, func_name: str) -> str:
    match = re.search(rf"function\s+{re.escape(func_name)}\s*\([^)]*\)\s*\{{", source)
    assert match is not None, f"Function {func_name} not found"
    start = match.end()
    depth = 1
    idx = start
    while idx < len(source) and depth > 0:
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        idx += 1
    assert depth == 0, f"Unbalanced braces in {func_name}"
    return source[start : idx - 1]


class _TelemetryStripParser(HTMLParser):
    """Minimal HTML parser extracting #telemetry-strip descendants and classes."""

    def __init__(self) -> None:
        super().__init__()
        self._stack: list[tuple[str, str, list[str]]] = []
        self.telemetry_strip_found = False
        self.metric_items: list[dict[str, Any]] = []
        self.rbac_wrap: dict[str, Any] | None = None
        self.rbac_deny_inside_wrap = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k: (v or "") for k, v in attrs}
        elem_id = attr_map.get("id", "")
        classes = [c for c in attr_map.get("class", "").split() if c]
        if elem_id == "telemetry-strip":
            self.telemetry_strip_found = True

        in_strip = any(pid == "telemetry-strip" for _, pid, _ in self._stack)
        if in_strip and "metric-item" in classes:
            entry = {"tag": tag, "id": elem_id, "classes": classes}
            self.metric_items.append(entry)
            if elem_id == "tel-rbac-wrap":
                self.rbac_wrap = entry

        if elem_id == "tel-rbac-deny" and any(pid == "tel-rbac-wrap" for _, pid, _ in self._stack):
            self.rbac_deny_inside_wrap = True

        self._stack.append((tag, elem_id, classes))

    def handle_endtag(self, tag: str) -> None:
        for idx in range(len(self._stack) - 1, -1, -1):
            if self._stack[idx][0] == tag:
                del self._stack[idx:]
                break


def test_unconfigured_and_enabled_empty_return_zeroed_safe_structures(tmp_path: Path) -> None:
    """Unconfigured and enabled-empty rigs return zeroed RBAC structures without raising."""
    unconfigured_rig = tmp_path / "missing" / ".stigmerig"
    assert summarize_mcp_rbac_dir(unconfigured_rig) == _expected_zero_summary(enabled=False)

    exp_unconf = TelemetryExporter(StigmeRigDB(rig_dir=unconfigured_rig))
    assert exp_unconf.compute_mcp_rbac_metrics() == _expected_zero_metrics(enabled=False)
    assert exp_unconf.summarize_mcp_rbac() == _expected_zero_summary(enabled=False)

    enabled_empty_rig = _write_rig_files(tmp_path / "enabled_empty" / ".stigmerig", mcp_cfg={"audit_rbac": True})
    assert summarize_mcp_rbac_dir(enabled_empty_rig) == _expected_zero_summary(enabled=True)

    exp_empty = TelemetryExporter(StigmeRigDB(rig_dir=enabled_empty_rig))
    assert exp_empty.compute_mcp_rbac_metrics() == _expected_zero_metrics(enabled=True)
    assert exp_empty.summarize_mcp_rbac() == _expected_zero_summary(enabled=True)


@pytest.mark.parametrize(
    ("label", "raw_stats"),
    [
        ("corrupt_json", "{not valid json"),
        ("empty_file", ""),
        ("non_dict_json", "[]"),
        ("wrong_schema_version_int", '{"schema_version": 2, "allow": 10, "deny": 3}'),
        ("wrong_schema_version_str", '{"schema_version": "1", "allow": 10, "deny": 3}'),
        ("missing_schema_version", '{"allow": 10, "deny": 3}'),
        ("oversized_payload", '{"schema_version": 1, "allow": 7, "deny": 2, "pad": "' + ("x" * 262200) + '"}'),
    ],
    ids=[
        "corrupt_json",
        "empty_file",
        "non_dict_json",
        "wrong_schema_version_int",
        "wrong_schema_version_str",
        "missing_schema_version",
        "oversized_payload",
    ],
)
def test_corrupt_wrong_schema_and_oversized_return_zeroed_safely(
    tmp_path: Path,
    label: str,
    raw_stats: str,
) -> None:
    """Corrupt JSON, wrong schema_version, and >262,144-byte stats files return zeroed RBAC output."""
    rig_dir = _write_rig_files(
        tmp_path / label / ".stigmerig",
        mcp_cfg={"audit_rbac": True},
        raw_stats=raw_stats,
    )
    if label == "oversized_payload":
        assert (rig_dir / "mcp_rbac_stats.json").stat().st_size > 262144

    assert summarize_mcp_rbac_dir(rig_dir) == _expected_zero_summary(enabled=True)
    exporter = TelemetryExporter(StigmeRigDB(rig_dir=rig_dir))
    assert exporter.compute_mcp_rbac_metrics() == _expected_zero_metrics(enabled=True)
    assert exporter.summarize_mcp_rbac() == _expected_zero_summary(enabled=True)


def test_corrupt_rig_json_falls_back_to_disabled_without_raising(tmp_path: Path) -> None:
    """Corrupt rig.json does not crash RBAC summarization and treats RBAC as disabled."""
    rig_dir = _write_rig_files(
        tmp_path / "bad_cfg" / ".stigmerig",
        raw_cfg="{corrupt-json",
        stats_payload={"schema_version": 1, "allow": 2, "deny": 1},
    )
    summary = summarize_mcp_rbac_dir(rig_dir)
    assert summary["enabled"] is False
    assert summary["allow"] == 2
    assert summary["deny"] == 1
    assert summary["total"] == 3


def test_bool_and_negative_counts_sanitized_to_zero(tmp_path: Path) -> None:
    """Boolean and negative integers in top-level and nested counters clamp safely to zero."""
    rig_dir = _write_rig_files(
        tmp_path / "bool_neg" / ".stigmerig",
        mcp_cfg={"audit_rbac": True},
        stats_payload={
            "schema_version": 1,
            "allow": True,
            "deny": -5,
            "by_tool": {
                "tool_bool": {"allow": False, "deny": True},
                "tool_neg": {"allow": 1, "deny": -3},
                "tool_bad_type": "invalid",
            },
            "by_role": {
                "role_bool": {"deny": True},
                "role_neg": {"deny": -2},
            },
            "by_reason": {
                "allowed": True,
                "denied_tool": True,
                "unknown_role": -4,
            },
        },
    )

    summary = summarize_mcp_rbac_dir(rig_dir)
    assert summary == _expected_zero_summary(enabled=True)

    exporter = TelemetryExporter(StigmeRigDB(rig_dir=rig_dir))
    metrics = exporter.compute_mcp_rbac_metrics()
    assert metrics["enabled"] is True
    assert metrics["allow"] == 0 and type(metrics["allow"]) is int
    assert metrics["deny"] == 0 and type(metrics["deny"]) is int
    assert exporter.summarize_mcp_rbac() == _expected_zero_summary(enabled=True)


def test_symlink_and_junction_guards_return_zeroed_structure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mocked symlink/junction checks reject rig_dir, rig.json, and mcp_rbac_stats.json cleanly."""
    rig_dir = _write_rig_files(
        tmp_path / "sym_rig" / ".stigmerig",
        mcp_cfg={"audit_rbac": True},
        stats_payload={
            "schema_version": 1,
            "allow": 12,
            "deny": 4,
            "by_tool": {"stigmerig_guide": {"allow": 12, "deny": 4}},
            "by_role": {"reader": {"allow": 12, "deny": 4}},
            "by_reason": {"allowed": 12, "role_not_permitted": 4},
        },
    )
    stats_path = rig_dir / "mcp_rbac_stats.json"
    cfg_path = rig_dir / "rig.json"
    exporter = TelemetryExporter(StigmeRigDB(rig_dir=rig_dir))

    # 1. Symlink/junction stats file
    monkeypatch.setattr("stigmerig.db._is_link_or_junction", lambda p: Path(p) == stats_path)
    assert summarize_mcp_rbac_dir(rig_dir) == _expected_zero_summary(enabled=True)
    assert exporter.compute_mcp_rbac_metrics() == _expected_zero_metrics(enabled=True)
    assert exporter.summarize_mcp_rbac() == _expected_zero_summary(enabled=True)

    # 2. Symlink/junction rig_dir
    monkeypatch.setattr("stigmerig.db._is_link_or_junction", lambda p: Path(p) == rig_dir)
    assert summarize_mcp_rbac_dir(rig_dir) == _expected_zero_summary(enabled=False)
    assert exporter.compute_mcp_rbac_metrics() == _expected_zero_metrics(enabled=False)

    # 3. Symlink/junction rig.json disables enabled flag while still returning stats if stats_path safe
    monkeypatch.setattr("stigmerig.db._is_link_or_junction", lambda p: Path(p) == cfg_path)
    assert summarize_mcp_rbac_dir(rig_dir)["enabled"] is False


def test_populated_counters_sorting_key_sanitization_and_text_formatting(tmp_path: Path) -> None:
    """Populated counters compute exact totals/rates, sort ties, exclude 'allowed', and cap/strip keys."""
    long_tool = "tool_" + ("a" * 80)
    ctrl_tool = "bad\x00\n\t\rtool\x1b[31m\x7f"
    all_ctrl = "\x00\x01\x1f\x7f"
    long_role = "role_" + ("r" * 80)
    long_reason = "reason_" + ("z" * 80)

    rig_dir = _write_rig_files(
        tmp_path / "populated" / ".stigmerig",
        mcp_cfg={"audit_rbac": True},
        stats_payload={
            "schema_version": 1,
            "allow": 15,
            "deny": 9,
            "updated_at": "2026-12-19T01:02:03Z",
            "by_tool": {
                "zero_deny_tool": {"allow": 10, "deny": 0},
                "beta_tool": {"allow": 0, "deny": 3},
                "alpha_tool": {"allow": 1, "deny": 3},
                "top_tool": {"allow": 0, "deny": 5},
                ctrl_tool: {"allow": 0, "deny": 2},
                all_ctrl: {"allow": 0, "deny": 1},
                long_tool: {"allow": 0, "deny": 1},
            },
            "by_role": {
                "allowed_only_role": {"allow": 8, "deny": 0},
                "reader": {"allow": 1, "deny": 4},
                "guest": {"allow": 0, "deny": 4},
                long_role: {"allow": 0, "deny": 1},
            },
            "by_reason": {
                "allowed": 15,
                "role_not_permitted": 5,
                "unknown_role": 2,
                "denied_tool": 2,
                "zero_reason": 0,
                long_reason: 1,
            },
        },
    )

    summary = summarize_mcp_rbac_dir(rig_dir)
    assert summary["enabled"] is True
    assert summary["allow"] == 15
    assert summary["deny"] == 9
    assert summary["total"] == 24
    assert summary["deny_rate"] == 0.375
    assert summary["updated_at"] == "2026-12-19T01:02:03Z"

    # Default top_n=5, sorted descending by deny count then ascending lexicographically
    assert summary["top_denied_tools"] == [
        {"name": "top_tool", "deny": 5},
        {"name": "alpha_tool", "deny": 3},
        {"name": "beta_tool", "deny": 3},
        {"name": "badtool[31m", "deny": 2},
        {"name": "<redacted>", "deny": 1},
    ]
    assert summary["top_denied_roles"] == [
        {"name": "guest", "deny": 4},
        {"name": "reader", "deny": 4},
        {"name": long_role[:64], "deny": 1},
    ]
    assert summary["top_deny_reasons"] == [
        {"reason": "role_not_permitted", "count": 5},
        {"reason": "denied_tool", "count": 2},
        {"reason": "unknown_role", "count": 2},
        {"reason": long_reason[:64], "count": 1},
    ]
    assert all(r["reason"] != "allowed" for r in summary["top_deny_reasons"])

    # Verify top_n=10 includes long_tool and enforces <=64-char and no control characters
    full_summary = summarize_mcp_rbac_dir(rig_dir, top_n=10)
    for bucket_name, key_field in (
        ("top_denied_tools", "name"),
        ("top_denied_roles", "name"),
        ("top_deny_reasons", "reason"),
    ):
        for entry in full_summary[bucket_name]:
            val = entry[key_field]
            assert len(val) <= 64
            assert all(ch.isprintable() and ord(ch) >= 32 and ord(ch) != 127 for ch in val)
    assert any(item["name"] == long_tool[:64] for item in full_summary["top_denied_tools"])

    # Exporter method parity
    exporter = TelemetryExporter(StigmeRigDB(rig_dir=rig_dir))
    assert exporter.summarize_mcp_rbac(top_n=3) == summarize_mcp_rbac_dir(rig_dir, top_n=3)

    # Plain-text formatter
    rendered = format_mcp_rbac_text(summary)
    assert "MCP RBAC Telemetry (enabled): allow=15 deny=9 total=24 deny_rate=37.5%" in rendered
    assert "  tool top_tool: 5 deny" in rendered
    assert "  role guest: 4 deny" in rendered
    assert "  reason role_not_permitted: 5" in rendered
    assert "reason allowed:" not in rendered

    disabled_text = format_mcp_rbac_text(_expected_zero_summary(enabled=False))
    assert disabled_text == "MCP RBAC Telemetry (disabled): allow=0 deny=0 total=0 deny_rate=0.0%"


def test_zero_secret_echo_across_mcp_stats_summarizer_and_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Secret strings in MCP arguments, unknown tools, or role env never echo in stats or RBAC outputs."""
    secret = "sk-rbac-secret-token-987654321"
    repo_root = tmp_path / "repo"
    rig = StigmeRigDB(rig_dir=repo_root / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    (rig.rig_dir / "rig.json").write_text(
        json.dumps({"mcp": {"audit_rbac": True, "roles": {"operator": ["stigmerig_guide", "stigmerig_task_create"]}}}),
        encoding="utf-8",
    )
    cfg = load_guard_config(repo_root)

    monkeypatch.setenv("STIGMERIG_MCP_ROLE", "operator")
    handle_jsonrpc_message(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "stigmerig_task_create", "arguments": {"id": "T-1", "title": secret}}}),
        cfg,
        session_id="secret-check",
    )
    handle_jsonrpc_message(
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": f"unknown_{secret}", "arguments": {"rig_dir": secret}}}),
        cfg,
        session_id="secret-check",
    )
    monkeypatch.setenv("STIGMERIG_MCP_ROLE", secret)
    handle_jsonrpc_message(
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "stigmerig_guide", "arguments": {}}}),
        cfg,
        session_id="secret-check",
    )

    assert secret not in (rig.rig_dir / "mcp_rbac_stats.json").read_text(encoding="utf-8")
    summary = summarize_mcp_rbac_dir(rig.rig_dir)
    assert secret not in json.dumps(summary)
    assert secret not in format_mcp_rbac_text(summary)
    assert secret not in json.dumps(TelemetryExporter(rig).summarize_mcp_rbac())

    for extra_flags in (["--json"], []):
        rc = cli.main(["--rig-dir", str(rig.rig_dir), "telemetry", "rbac", *extra_flags])
        assert rc == 0
        assert secret not in capsys.readouterr().out


def test_cli_telemetry_rbac_uninitialized_corrupt_populated_and_path_styles(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`stigmerig telemetry rbac [--json]` exits 0 on uninit, corrupt, populated, POSIX, and Windows paths."""
    # 1. Uninitialized dir (no queue.db, no audit.db, not even created)
    uninit_dir = tmp_path / "uninit" / ".stigmerig"
    assert not (uninit_dir / "queue.db").exists()
    assert not (uninit_dir / "audit.db").exists()

    assert cli.main(["--rig-dir", str(uninit_dir), "telemetry", "rbac"]) == 0
    assert "MCP RBAC Telemetry (disabled): allow=0 deny=0 total=0 deny_rate=0.0%" in capsys.readouterr().out

    assert cli.main(["--rig-dir", str(uninit_dir), "telemetry", "rbac", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == _expected_zero_summary(enabled=False)

    # 2. Corrupt stats without queue.db/audit.db
    corrupt_dir = _write_rig_files(
        tmp_path / "corrupt" / ".stigmerig",
        mcp_cfg={"audit_rbac": True},
        raw_stats="{broken-json",
    )
    assert cli.main(["--rig-dir", str(corrupt_dir), "telemetry", "rbac", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == _expected_zero_summary(enabled=True)
    assert cli.main(["--rig-dir", str(corrupt_dir), "telemetry", "rbac"]) == 0
    assert "MCP RBAC Telemetry (enabled): allow=0 deny=0 total=0 deny_rate=0.0%" in capsys.readouterr().out

    # 3. Populated stats without queue.db/audit.db, tested with POSIX and Windows-style --rig-dir
    pop_dir = _write_rig_files(
        tmp_path / "sub" / ".stigmerig",
        mcp_cfg={"audit_rbac": True},
        stats_payload={
            "schema_version": 1,
            "allow": 4,
            "deny": 1,
            "by_tool": {"stigmerig_task_done": {"allow": 0, "deny": 1}},
            "by_role": {"reader": {"allow": 4, "deny": 1}},
            "by_reason": {"allowed": 4, "role_not_permitted": 1},
        },
    )
    expected_pop = {
        "enabled": True,
        "allow": 4,
        "deny": 1,
        "total": 5,
        "deny_rate": 0.2,
        "top_denied_tools": [{"name": "stigmerig_task_done", "deny": 1}],
        "top_denied_roles": [{"name": "reader", "deny": 1}],
        "top_deny_reasons": [{"reason": "role_not_permitted", "count": 1}],
        "updated_at": None,
    }

    posix_abs = pop_dir.as_posix()
    rig_args = [posix_abs, "sub/.stigmerig"]
    if os.name == "nt":
        win_abs = str(pop_dir).replace("/", "\\")
        rig_args.extend([win_abs, "sub\\.stigmerig"])
    monkeypatch.chdir(tmp_path)
    for rig_arg in rig_args:
        assert cli.main(["--rig-dir", rig_arg, "telemetry", "rbac", "--json"]) == 0
        assert json.loads(capsys.readouterr().out) == expected_pop
        assert cli.main(["--rig-dir", rig_arg, "telemetry", "rbac"]) == 0
        text_out = capsys.readouterr().out
        assert "MCP RBAC Telemetry (enabled): allow=4 deny=1 total=5 deny_rate=20.0%" in text_out
        assert "  tool stigmerig_task_done: 1 deny" in text_out


def test_ui_actions_build_telemetry_summary_exposes_scalars_only(tmp_path: Path) -> None:
    """build_telemetry_summary exposes only mcp_rbac_enabled and mcp_rbac_deny scalars."""
    unconf = tmp_path / "unconf" / ".stigmerig"
    unconf_summary = build_telemetry_summary(unconf)
    assert unconf_summary["mcp_rbac_enabled"] is False
    assert unconf_summary["mcp_rbac_deny"] == 0

    rig = StigmeRigDB(rig_dir=tmp_path / "ui_rig" / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    _write_rig_files(
        rig.rig_dir,
        mcp_cfg={"audit_rbac": True},
        stats_payload={
            "schema_version": 1,
            "allow": 11,
            "deny": 7,
            "by_tool": {"canary_tool_secret_name": {"allow": 11, "deny": 7}},
            "by_role": {"canary_role_secret_name": {"allow": 11, "deny": 7}},
            "by_reason": {"allowed": 11, "canary_reason_secret_name": 7},
        },
    )

    summary = build_telemetry_summary(rig.rig_dir)
    assert summary["mcp_rbac_enabled"] is True and type(summary["mcp_rbac_enabled"]) is bool
    assert summary["mcp_rbac_deny"] == 7 and type(summary["mcp_rbac_deny"]) is int

    for forbidden_key in (
        "by_tool",
        "by_role",
        "by_reason",
        "mcp_rbac",
        "top_denied_tools",
        "top_denied_roles",
        "top_deny_reasons",
    ):
        assert forbidden_key not in summary

    serialized = json.dumps(summary)
    for raw_canary in ("canary_tool_secret_name", "canary_role_secret_name", "canary_reason_secret_name"):
        assert raw_canary not in serialized

    # Negative/bool deny values clamp to 0 scalar
    _write_rig_files(
        rig.rig_dir,
        mcp_cfg={"audit_rbac": True},
        stats_payload={"schema_version": 1, "allow": True, "deny": -9},
    )
    clamped = build_telemetry_summary(rig.rig_dir)
    assert clamped["mcp_rbac_enabled"] is True
    assert clamped["mcp_rbac_deny"] == 0


def test_ui_deny_badge_static_invariants_in_index_html_and_app_js() -> None:
    """index.html and app.js satisfy Cowan cap (4 metrics), hidden badge, syncRbacDenyBadge, and zero innerHTML."""
    index_html = (UI_DIR / "index.html").read_text(encoding="utf-8")
    parser = _TelemetryStripParser()
    parser.feed(index_html)
    parser.close()

    assert parser.telemetry_strip_found is True
    assert len(parser.metric_items) == 4, f"Expected 4 .metric-item nodes (Cowan cap), found {len(parser.metric_items)}"
    assert parser.rbac_wrap is not None
    assert "hidden" in parser.rbac_wrap["classes"]
    assert parser.rbac_deny_inside_wrap is True

    app_js = (UI_DIR / "app.js").read_text(encoding="utf-8")
    code_only = _strip_js_comments(app_js)
    assert "innerHTML" not in app_js
    assert "innerHTML" not in code_only

    sync_body = _extract_js_function_body(code_only, "syncRbacDenyBadge")
    assert "tel-rbac-wrap" in sync_body
    assert "tel-rbac-deny" in sync_body
    assert "textContent" in sync_body
    assert "'urgent'" in sync_body or '"urgent"' in sync_body
    assert "classList.toggle" in sync_body

    fetch_body = _extract_js_function_body(code_only, "fetchTelemetrySummary")
    assert "syncRbacDenyBadge(" in fetch_body
    assert "mcp_rbac_enabled" in fetch_body
    assert "mcp_rbac_deny" in fetch_body
