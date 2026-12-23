"""Security, airgap, ETag, and handoff enrichment tests for /api/activity and ui_actions."""

from __future__ import annotations

import json
from pathlib import Path
import threading
import urllib.error
import urllib.request
from typing import Any

from stigmerig.db import StigmeRigDB
from stigmerig import ui_actions, ui_server


def _seed_rig(rig_dir: Path) -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    rig.create_task("TSK-PUB", "Public task", archetype="diff_synthesizer", tags="ui")
    rig.create_task("TSK-PRIV", "Private task", archetype="diff_synthesizer", tags="restricted-lane")
    with rig.get_queue_conn() as conn:
        rig._ensure_agent_events_table(conn)
        conn.execute(
            "INSERT INTO agent_events (id, author_id, recipient_id, task_id, kind, topic, payload, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'unread', ?)",
            (
                "ev-pub", "planner", "builder", "TSK-PUB", 1, "handoff.request",
                json.dumps({"schema": "handoff.v1", "asked_by": "planner", "return_to": "planner", "summary": "Build UI"}),
                "2026-12-23T10:00:00Z",
            ),
        )
        conn.execute(
            "INSERT INTO agent_events (id, author_id, recipient_id, task_id, kind, topic, payload, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'unread', ?)",
            (
                "ev-stage-hidden", "planner", "builder", "TSK-PUB", 1, "stage.review",
                json.dumps({"stage": "Hidden", "detail": "Do not leak", "flag": True}),
                "2026-12-23T10:05:00Z",
            ),
        )
        conn.execute(
            "INSERT INTO agent_events (id, author_id, recipient_id, task_id, kind, topic, payload, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'unread', ?)",
            (
                "ev-priv", "planner", "builder", "TSK-PRIV", 1, "handoff.request",
                json.dumps({"schema": "handoff.v1", "summary": "Private summary"}),
                "2026-12-23T10:10:00Z",
            ),
        )
        conn.execute(
            "INSERT INTO agent_events (id, author_id, recipient_id, task_id, kind, topic, payload, status, created_at) "
            "VALUES (?, ?, ?, NULL, ?, ?, ?, 'unread', ?)",
            ("ev-null", "system", None, 1, "heartbeat", json.dumps({"summary": "Orphan ping"}), "2026-12-23T10:15:00Z"),
        )
        conn.commit()
    return rig


def _event_filter_no_flag(row: dict[str, Any]) -> bool:
    raw = str(row.get("payload") or "")
    if raw.strip().startswith("{"):
        try:
            if json.loads(raw).get("flag"):
                return False
        except json.JSONDecodeError:
            return False
    return True


def _task_filter_public(row: dict[str, Any]) -> bool:
    return "restricted-lane" not in str(row.get("tags") or "")


def _get(url: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers.items()), exc.read().decode("utf-8")


def test_query_activity_and_task_enrichment_fail_closed(tmp_path: Path) -> None:
    rig = _seed_rig(tmp_path / ".stigmerig")
    with rig.get_queue_conn() as conn:
        # Without event_filter while task_filter is set: NULL-task orphan must be dropped.
        no_ef = ui_actions.query_public_activity(conn, task_filter=_task_filter_public)
        assert [i["id"] for i in no_ef] == ["ev-stage-hidden", "ev-pub"]

        with_ef = ui_actions.query_public_activity(
            conn, task_filter=_task_filter_public, event_filter=_event_filter_no_flag
        )
        assert [i["id"] for i in with_ef] == ["ev-null", "ev-pub"]

        tasks = ui_actions.query_public_tasks(
            conn, task_filter=_task_filter_public, event_filter=_event_filter_no_flag
        )
        assert len(tasks) == 1
        t = tasks[0]
        assert t["pipeline_stage"] is None
        assert t["handoff"]["asked_by"] == "planner"
        assert t["handoff"]["summary"] == "Build UI"
        assert isinstance(t["wait_seconds"], int) and t["wait_label"]

        ny = ui_actions.build_needs_you_queue(
            conn, tmp_path / ".stigmerig", _task_filter_public, event_filter=_event_filter_no_flag
        )
        assert isinstance(ny["fleet_headline"], str) and ny["fleet_headline"]


def test_activity_endpoint_etag_validation_and_sentinel(tmp_path: Path) -> None:
    rig_dir = tmp_path / "open" / ".stigmerig"
    _seed_rig(rig_dir)
    hooks = ui_server.ServerHooks(task_filter=_task_filter_public, event_filter=_event_filter_no_flag)
    srv = ui_server.StigmeRigUIServer(("127.0.0.1", 0), ui_server.StigmeRigUIHandler, rig_dir=rig_dir, hooks=hooks)
    thr = threading.Thread(target=srv.serve_forever, daemon=True)
    thr.start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        code, hdrs, body = _get(f"{base}/api/activity?limit=10")
        assert code == 200
        data = json.loads(body)
        assert data["ok"] is True and data["count"] == 2
        etag = hdrs.get("ETag") or hdrs.get("Etag")
        assert etag

        code304, _, _ = _get(f"{base}/api/activity?limit=10", {"If-None-Match": etag})
        assert code304 == 304

        code_bad_lim, _, _ = _get(f"{base}/api/activity?limit=999")
        assert code_bad_lim == 400
        code_bad_nan, _, _ = _get(f"{base}/api/activity?limit=abc")
        assert code_bad_nan == 400
        code_bad_since, _, _ = _get(f"{base}/api/activity?since=not-iso")
        assert code_bad_since == 400
        code_ok_since, _, body_since = _get(f"{base}/api/activity?since=2026-12-23T10:05:00Z")
        assert code_ok_since == 200
        assert json.loads(body_since)["count"] == 1
    finally:
        srv.shutdown()
        srv.server_close()
        thr.join(timeout=3.0)

    # Sentinel-protected rig returns HTTP 403 on /api/activity
    sent_root = tmp_path / "protected"
    sent_rig = sent_root / ".stigmerig"
    _seed_rig(sent_rig)
    (sent_root / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("stop", encoding="utf-8")
    srv2 = ui_server.StigmeRigUIServer(("127.0.0.1", 0), ui_server.StigmeRigUIHandler, rig_dir=sent_rig)
    thr2 = threading.Thread(target=srv2.serve_forever, daemon=True)
    thr2.start()
    try:
        code403, _, _ = _get(f"http://127.0.0.1:{srv2.server_address[1]}/api/activity")
        assert code403 == 403
    finally:
        srv2.shutdown()
        srv2.server_close()
        thr2.join(timeout=3.0)


def test_oversight_etag_tracks_event_filter_identity(tmp_path: Path) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig = _seed_rig(rig_dir)
    h1 = ui_server.ServerHooks(task_filter=_task_filter_public)
    h2 = ui_server.ServerHooks(task_filter=_task_filter_public, event_filter=_event_filter_no_flag)
    with rig.get_queue_conn() as conn:
        e1 = ui_server.compute_oversight_etag(conn, rig_dir, h1, "needs-you|2026-12-23T10:00")
        e2 = ui_server.compute_oversight_etag(conn, rig_dir, h2, "needs-you|2026-12-23T10:00")
        e3 = ui_server.compute_oversight_etag(conn, rig_dir, h2, "press|front_page||2026-12-23T10")
        e4 = ui_server.compute_oversight_etag(conn, rig_dir, h2, "press|front_page||2026-12-23T11")
    assert e1 != e2
    assert e3 != e4
