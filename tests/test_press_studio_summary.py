"""Unit tests for Press studio_brief (since_yesterday and at_risk)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from stigmerig.press import (
    _compute_studio_brief,
    apply_front_page_limit,
    build_front_page_digest,
    compact_front_page_json,
)


def _iso_offset(hours: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_studio_brief_window_priority_and_cap() -> None:
    now = "2026-12-23T12:00:00Z"
    tasks = [
        {"id": "T-DONE-NEW", "status": "done", "updated_at": "2026-12-23T06:00:00Z", "repo_id": "alpha"},
        {"id": "T-DONE-OLD", "status": "done", "updated_at": "2026-12-20T06:00:00Z", "repo_id": "beta"},
        {"id": "T-BLK-1", "status": "blocked", "title": "Blocked one", "tags": "human-hold", "repo_id": "alpha"},
        {"id": "T-BLK-2", "status": "blocked", "title": "Blocked two", "repo_id": "alpha"},
        {"id": "T-HOLD-1", "status": "human_hold", "title": "Hold one", "repo_id": "beta"},
        {"id": "T-STALE-1", "status": "working", "title": "Stale work", "updated_at": "2026-12-21T00:00:00Z"},
        {"id": "T-STALE-2", "status": "review", "title": "Stale review", "updated_at": "2026-12-20T00:00:00Z"},
        {"id": "T-FRESH", "status": "working", "title": "Fresh work", "updated_at": "2026-12-23T11:00:00Z"},
    ]
    brief = _compute_studio_brief(tasks, now_iso=now)
    sy = brief["since_yesterday"]
    assert sy == {
        "finished": 1,
        "open": 6,
        "projects": 2,
        "waiting_on_you": 3,
        "window_fallback": False,
    }
    at_risk = brief["at_risk"]
    assert len(at_risk) == 4
    assert [a["task_id"] for a in at_risk] == ["T-BLK-1", "T-BLK-2", "T-HOLD-1", "T-STALE-1"]


def test_studio_brief_window_fallback_and_single_local_project() -> None:
    brief = _compute_studio_brief(
        [
            {"id": "T-1", "status": "done", "updated_at": ""},
            {"id": "T-2", "status": "done", "updated_at": "not-a-timestamp"},
        ],
        now_iso="2026-12-23T12:00:00Z",
    )
    sy = brief["since_yesterday"]
    assert sy["finished"] == 2
    assert sy["window_fallback"] is True
    assert sy["projects"] == 1
    assert brief["at_risk"] == []


def test_front_page_digest_respects_task_filter_and_compat_helpers() -> None:
    tasks = [
        {"id": "PUB-1", "title": "Public", "status": "done", "updated_at": _iso_offset(-2)},
        {"id": "PRIV-1", "title": "Hidden", "status": "blocked", "tags": "secret-lane"},
    ]
    digest = build_front_page_digest(
        tasks,
        {},
        [],
        {"audit_chain_ok": True},
        task_filter=lambda t: "secret-lane" not in str(t.get("tags") or ""),
        repo_id="demo",
    )
    assert digest["studio_brief"]["since_yesterday"]["finished"] == 1
    assert digest["studio_brief"]["at_risk"] == []
    assert "AT RISK" not in digest["markdown"]

    limited = apply_front_page_limit(digest, 1)
    assert "studio_brief" in limited
    compact = compact_front_page_json(digest)
    assert "studio_brief" in compact
    assert "markdown" not in compact
