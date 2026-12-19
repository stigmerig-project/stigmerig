"""Hermetic tests for Cycle 33 Track B sentinel, symlink, diff_metrics, and NIST O_NOFOLLOW guards."""

from __future__ import annotations

import http.client
import json
import sqlite3
import sys
import threading
from pathlib import Path
from typing import Any, Optional

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import db_helpers, nist_report, policy, ui_actions  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.ui_server import ServerHooks, create_ui_server  # noqa: E402

_FIVE_ENDPOINTS = (
    "/api/telemetry/summary",
    "/api/doctor",
    "/api/nist-report",
    "/api/policy",
    "/api/bundle",
)


def _init_rig(base: Path, name: str = "repo") -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=base / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    return rig


def _start_ui(rig_dir: Path, hooks: Optional[ServerHooks] = None) -> tuple[Any, int, threading.Thread]:
    srv = create_ui_server(rig_dir=rig_dir, port=0, hooks=hooks)
    port = int(srv.server_address[1])
    thr = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thr.start()
    return srv, port, thr


def _stop_ui(srv: Any, thr: threading.Thread) -> None:
    srv.shutdown()
    srv.server_close()
    thr.join(timeout=2.0)


def _http_get(port: int, path: str) -> tuple[int, dict[str, Any]]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()


def _insert_review_task_with_raw_payload(rig: StigmeRigDB, task_id: str, payload: str) -> None:
    rig.create_task(task_id, f"Review {task_id}")
    rig.claim_task(task_id, "CoderA")
    with rig.get_queue_conn() as conn:
        conn.execute("UPDATE tasks SET status = 'review' WHERE id = ?", (task_id,))
        conn.execute(
            "INSERT INTO task_events (task_id, event_type, agent, payload, timestamp) "
            "VALUES (?, 'review_submitted', 'CoderA', ?, '2026-01-01T00:00:00Z')",
            (task_id, payload),
        )
        conn.commit()


@pytest.mark.parametrize("sentinel_name", ["DO_NOT_READ_UNLESS_REQUESTED.md", "do_not_read_unless_requested.md"])
@pytest.mark.parametrize("placement", ["rig_dir", "parent", "ancestor"])
@pytest.mark.parametrize("use_hooks", [False, True])
def test_ui_sentinel_ancestor_airgap_blocks_all_five_endpoints(
    tmp_path: Path,
    sentinel_name: str,
    placement: str,
    use_hooks: bool,
) -> None:
    """Case-insensitive sentinel in rig_dir, parent, or deeper ancestor returns 403 on all 5 endpoints."""
    rig_root = tmp_path / "workspace" / "team_a" / "repo"
    rig = StigmeRigDB(rig_dir=rig_root / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    target_dir = {"rig_dir": rig.rig_dir, "parent": rig.rig_dir.parent, "ancestor": tmp_path / "workspace"}[placement]
    (target_dir / sentinel_name).write_text("airgap\n", encoding="utf-8")
    hooks = ServerHooks(task_filter=lambda row: "personal" not in str(row.get("tags") or "").lower()) if use_hooks else None

    srv, port, thr = _start_ui(rig.rig_dir, hooks=hooks)
    try:
        for endpoint in _FIVE_ENDPOINTS:
            status, body = _http_get(port, endpoint)
            assert status == 403, f"expected 403 on {endpoint}, got {status}"
            assert body == {"error": "Sentinel-protected rig is airgapped"}
    finally:
        _stop_ui(srv, thr)


def test_ui_non_sentinel_rig_allows_all_five_endpoints(tmp_path: Path) -> None:
    """Normal rig without sentinel files returns 200 on all 5 endpoints."""
    rig = _init_rig(tmp_path, name="clean_repo")
    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        for endpoint in _FIVE_ENDPOINTS:
            status, body = _http_get(port, endpoint)
            assert status == 200, f"expected 200 on {endpoint}, got {status}"
            assert isinstance(body, dict)
    finally:
        _stop_ui(srv, thr)


def test_ui_symlinked_rig_json_and_queue_db_diagnostics_return_200(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Symlinked rig.json and queue.db diagnostics on /api/doctor and /api/policy return 200."""
    rig = _init_rig(tmp_path, name="symlink_diag_repo")
    blocked = {rig.rig_dir / "rig.json", rig.rig_dir / "queue.db"}
    monkeypatch.setattr(db_helpers, "_is_reparse_link", lambda p: Path(p) in blocked)
    monkeypatch.setattr(policy, "_is_reparse_link", lambda p: Path(p) in blocked)

    srv, port, thr = _start_ui(rig.rig_dir)
    try:
        doc_status, doc_body = _http_get(port, "/api/doctor")
        pol_status, pol_body = _http_get(port, "/api/policy")
        assert doc_status == 200
        assert pol_status == 200
        assert any(i.get("code") == "queue_symlink_blocked" for i in doc_body["state_and_audit"]["issues"])
        assert any(i.get("code") == "policy_symlink_blocked" for i in pol_body["issues"])
    finally:
        _stop_ui(srv, thr)


def test_safe_diff_int_handles_malformed_and_preserves_valid_values() -> None:
    """_safe_diff_int coerces valid ints/strings and defaults malformed/nan/inf/negative values to 0."""
    bad_vals: list[Any] = ["abc", "12.5", None, True, ["x"], {"a": 1}, float("nan"), float("inf"), -3]
    for bad in bad_vals:
        assert ui_actions._safe_diff_int({"k": bad}, "k") == 0
    assert ui_actions._safe_diff_int({"net_loc_delta": -7}, "net_loc_delta", allow_negative=True) == -7
    assert ui_actions._safe_diff_int({"lines_added": "12"}, "lines_added") == 12
    assert ui_actions._safe_diff_int({"net_loc_delta": "-7"}, "net_loc_delta", allow_negative=True) == -7


def test_build_review_card_handles_malformed_diff_metrics(tmp_path: Path) -> None:
    """build_review_card returns 200 with 0 defaults on malformed diff_metrics while keeping valid values."""
    rig = _init_rig(tmp_path, name="diff_metrics_repo")
    cases = [
        ("TSK-BAD-1", {"lines_added": "abc", "lines_deleted": "12.5", "files_deleted": None, "net_loc_delta": True}),
        ("TSK-BAD-2", {"lines_added": ["x"], "lines_deleted": {"a": 1}, "files_deleted": -4, "net_loc_delta": -7}),
        ("TSK-BAD-3", {"lines_added": float("nan"), "lines_deleted": float("inf"), "files_deleted": "12", "net_loc_delta": "abc"}),
    ]
    for task_id, dm in cases:
        _insert_review_task_with_raw_payload(rig, task_id, json.dumps({"summary": "Check", "diff_metrics": dm}))

    with rig.get_queue_conn() as conn:
        conn.row_factory = sqlite3.Row
        c1, p1 = ui_actions.build_review_card(conn, rig.rig_dir, "TSK-BAD-1")
        c2, p2 = ui_actions.build_review_card(conn, rig.rig_dir, "TSK-BAD-2")
        c3, p3 = ui_actions.build_review_card(conn, rig.rig_dir, "TSK-BAD-3")

    assert (c1, c2, c3) == (200, 200, 200)
    assert p1["diff"]["lines_added"] == 0 and p1["diff"]["lines_deleted"] == 0 and p1["diff"]["files_deleted"] == 0 and p1["diff"]["net_loc_delta"] == 0
    assert p2["diff"]["lines_added"] == 0 and p2["diff"]["lines_deleted"] == 0 and p2["diff"]["files_deleted"] == 0 and p2["diff"]["net_loc_delta"] == -7
    assert p3["diff"]["lines_added"] == 0 and p3["diff"]["lines_deleted"] == 0 and p3["diff"]["files_deleted"] == 12 and p3["diff"]["net_loc_delta"] == 0


def test_build_needs_you_queue_succeeds_with_malformed_diff_metrics(tmp_path: Path) -> None:
    """build_needs_you_queue succeeds without crashing when a review task has malformed diff_metrics."""
    rig = _init_rig(tmp_path, name="needs_you_repo")
    payload = json.dumps({"summary": "Malformed metrics", "diff_metrics": {"lines_added": "abc", "net_loc_delta": float("nan")}})
    _insert_review_task_with_raw_payload(rig, "TSK-NY-1", payload)

    with rig.get_queue_conn() as conn:
        conn.row_factory = sqlite3.Row
        queue = ui_actions.build_needs_you_queue(conn, rig.rig_dir)

    assert queue["count"] == 1
    assert queue["review_count"] == 1
    assert queue["items"][0]["task_id"] == "TSK-NY-1"
    assert queue["items"][0]["diff"]["lines_added"] == 0
    assert queue["items"][0]["diff"]["net_loc_delta"] == 0


def test_build_telemetry_summary_blocks_symlinked_friction_jsonl(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mocked _is_link_or_junction on friction.jsonl causes build_telemetry_summary to report friction_count == 0."""
    rig = _init_rig(tmp_path, name="friction_link_repo")
    fpath = rig.rig_dir / "friction.jsonl"
    fpath.write_text('{"note":"one"}\n{"note":"two"}\n', encoding="utf-8")
    assert ui_actions.build_telemetry_summary(rig.rig_dir)["friction_count"] == 2

    monkeypatch.setattr(ui_actions, "_is_link_or_junction", lambda p: Path(p) == fpath)
    summary = ui_actions.build_telemetry_summary(rig.rig_dir)
    assert summary["friction_count"] == 0


@pytest.mark.parametrize("target_kind", ["rig_json", "rig_dir"])
def test_nist_report_reparse_guard_returns_none_and_unconfigured(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    target_kind: str,
) -> None:
    """Mocked _is_reparse_link on rig.json or rig_dir skips reading config and leaves controls unconfigured."""
    rig = _init_rig(tmp_path, name="nist_reparse_repo")
    (rig.rig_dir / "rig.json").write_text(
        json.dumps({
            "traps": {"registry_path": "traps.json"},
            "mcp": {"allowed_tools": ["read_file"]},
            "budgets": {"max_tokens": 10000, "max_usd": 5.0},
        }),
        encoding="utf-8",
    )
    flagged = (rig.rig_dir / "rig.json") if target_kind == "rig_json" else rig.rig_dir
    monkeypatch.setattr(nist_report, "_is_reparse_link", lambda p: Path(p) == flagged)

    assert nist_report._read_rig_json_safe(rig.rig_dir) is None
    report = nist_report.build_nist_compliance_report(rig.rig_dir)
    by_id = {row["control_id"]: row for row in report["controls"]}
    assert by_id["SP 800-218A PW.4 / AI 600-1 MEASURE-2.7"]["status"] == "unconfigured"
    assert by_id["CAISI Tenets 1, 2, 7, 8"]["status"] == "unconfigured"
    assert by_id["CAISI Tenet 9 / AI 600-1 MANAGE-2.4"]["status"] == "unconfigured"


def test_nist_read_rig_json_safe_rejects_malformed_utf8_and_non_dict_json(tmp_path: Path) -> None:
    """_read_rig_json_safe returns None cleanly on invalid UTF-8 bytes and non-dict JSON payloads."""
    rig_dir = tmp_path / "repo" / ".stigmerig"
    rig_dir.mkdir(parents=True)
    cfg_path = rig_dir / "rig.json"

    cfg_path.write_bytes(b"\xff\xfe\xfd\x80")
    assert nist_report._read_rig_json_safe(rig_dir) is None

    for raw in ('["list", "payload"]', '"scalar"', "42", "null"):
        cfg_path.write_text(raw, encoding="utf-8")
        assert nist_report._read_rig_json_safe(rig_dir) is None
