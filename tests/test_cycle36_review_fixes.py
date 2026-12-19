"""Regression tests for Cycle 36 pro-review fixes."""

from __future__ import annotations

import datetime
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import db_helpers  # noqa: E402
from stigmerig import policy as policy_mod  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.health import measure_units  # noqa: E402
from stigmerig.policy import simulate_policy_decision  # noqa: E402


def test_simulate_custom_non_default_rig_dir_reads_strict_rig_json(tmp_path: Path) -> None:
    """Custom non-.stigmerig rig_dir reads raw_rig/rig.json instead of failing open to .stigmerig."""
    repo = tmp_path / "custom_rig_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")

    default_rig = repo / ".stigmerig"
    default_rig.mkdir(parents=True)
    (default_rig / "rig.json").write_text(
        json.dumps({"version": "0.3.4", "mcp": {"allowed_tools": ["stigmerig_task_list"]}}),
        encoding="utf-8",
    )

    staging_rig = repo / ".rig-staging"
    staging_rig.mkdir(parents=True)
    (staging_rig / "rig.json").write_text(
        json.dumps({"version": "0.3.4", "mcp": {"denied_tools": ["stigmerig_task_list"]}}),
        encoding="utf-8",
    )

    res = simulate_policy_decision(staging_rig, tool="stigmerig_task_list", path="src/app.py")
    assert res["exit_code"] == 1
    assert res["allowed"] is False
    assert res["deciding_layer"] == "rbac"
    assert res["reason_code"] == "denied_tool"


def test_simulate_repo_root_sentinel_and_ancestor_reparse_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Repo-root sentinel blocks root-level scopes and ancestor _is_reparse_link fails closed (exit 2)."""
    repo = tmp_path / "sentinel_repo"
    rig_dir = repo / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (rig_dir / "rig.json").write_text(
        json.dumps({"version": "0.3.4", "mcp": {"allowed_tools": ["stigmerig_task_list"]}}),
        encoding="utf-8",
    )
    (repo / "secret.txt").write_text("top-secret\n", encoding="utf-8")
    (repo / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")

    for scope in ("secret.txt", "DO_NOT_READ_UNLESS_REQUESTED.md"):
        res = simulate_policy_decision(rig_dir, tool="stigmerig_task_list", path=scope)
        assert res["exit_code"] == 1
        assert res["allowed"] is False
        assert res["deciding_layer"] == "airgap"
        assert res["reason_code"] == "sentinel_blocked"

    monkeypatch.setattr(policy_mod, "_is_reparse_link", lambda p: Path(p) == repo)
    sym_res = simulate_policy_decision(rig_dir, tool="stigmerig_task_list", path="secret.txt")
    assert sym_res["exit_code"] == 2
    assert sym_res["allowed"] is False
    assert sym_res["deciding_layer"] == "airgap"
    assert sym_res["reason_code"] == "rig_symlink_blocked"


def test_same_second_precedent_ordering_and_journal_disables_immutable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Same-second precedents respect rowid recency and -journal omits immutable=1 in open_sqlite_readonly."""
    repo = tmp_path / "precedent_repo"
    rig_dir = repo / ".stigmerig"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")

    fixed_ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    monkeypatch.setattr("stigmerig.db.utc_now_iso", lambda: fixed_ts)
    db = StigmeRigDB(rig_dir=rig_dir, workspace_root=repo)
    db.init_rig(scaffold_icm=False)
    (rig_dir / "rig.json").write_text(
        json.dumps({"version": "0.3.4", "mcp": {"allowed_tools": ["stigmerig_task_list"]}}),
        encoding="utf-8",
    )
    first = db.record_escalation_resolution("PREFLIGHT", "src/*", "approve_and_delegate_scope", "human:lead")
    second = db.record_escalation_resolution("PREFLIGHT", "src/*", "reject_always_ask", "human:lead")
    assert first["created_at"] == second["created_at"] == fixed_ts

    res = simulate_policy_decision(rig_dir, tool="stigmerig_task_list", path="src/app.py")
    assert res["exit_code"] == 1
    assert res["allowed"] is False
    assert res["deciding_layer"] == "escalation"
    assert res["reason_code"] == "ask_human"

    j_db = rig_dir / "journaled.db"
    raw_conn = sqlite3.connect(str(j_db))
    raw_conn.execute("PRAGMA journal_mode=DELETE;")
    raw_conn.execute("CREATE TABLE items (val TEXT);")
    raw_conn.execute("INSERT INTO items (val) VALUES ('ok');")
    raw_conn.commit()
    raw_conn.close()
    j_db.with_name(j_db.name + "-journal").write_bytes(b"")

    seen_uris: list[tuple[str, bool]] = []
    orig_connect = sqlite3.connect
    monkeypatch.setattr(
        db_helpers.sqlite3,
        "connect",
        lambda dsn, *a, **kw: (seen_uris.append((str(dsn), bool(kw.get("uri")))), orig_connect(dsn, *a, **kw))[1],
    )
    conn = db_helpers.open_sqlite_readonly(j_db, rig_dir)
    try:
        assert conn.execute("SELECT val FROM items").fetchone()[0] == "ok"
    finally:
        conn.close()
    assert len(seen_uris) == 1 and seen_uris[0][1] is True
    assert seen_uris[0][0].endswith("?mode=ro") and "immutable=1" not in seen_uris[0][0]


def test_compute_topology_and_dmv_metrics_core4_cc_bound() -> None:
    """TelemetryExporter.compute_topology_and_dmv_metrics satisfies Core-4 CC <= 15."""
    telemetry_path = SRC_DIR / "stigmerig" / "telemetry.py"
    units = [
        u
        for u in measure_units(telemetry_path)
        if u["name"] == "TelemetryExporter.compute_topology_and_dmv_metrics"
    ]
    assert len(units) == 1
    assert units[0]["cc"] <= 15
