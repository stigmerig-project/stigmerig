"""Hermetic unit tests for stigmerig.handoff pure leaf module."""

from __future__ import annotations

import ast
from pathlib import Path
import pytest

from stigmerig import handoff

SRC_PATH = Path(__file__).resolve().parents[1] / "src" / "stigmerig" / "handoff.py"


def test_handoff_module_is_pure_and_clean_room() -> None:
    raw = SRC_PATH.read_text(encoding="utf-8")
    assert "is_personal" not in raw
    tree = ast.parse(raw)
    banned = {"sqlite3", "os", "pathlib", "urllib", "http", "socket", "subprocess"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not any(a.name.split(".")[0] in banned for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in banned


def test_parse_handoff_envelope_defaults_and_sanitizes() -> None:
    env = handoff.parse_handoff_envelope({
        "asked_by": "  planner  ",
        "recipient_id": "builder",
        "task_id": "TASK-101",
        "summary": "Review\x00\n\tthis   " + ("x" * 240),
    })
    assert env.asked_by == "planner"
    assert env.return_to == "planner"
    assert env.handoff_kind == "request"
    assert len(env.summary) == handoff.SUMMARY_MAX_CHARS
    assert "\x00" not in env.summary and "\n" not in env.summary
    payload = handoff.build_handoff_payload(env)
    assert payload["schema"] == "handoff.v1"
    assert set(payload.keys()) == {"schema", "asked_by", "return_to", "summary", "handoff_kind"}


def test_parse_handoff_envelope_return_and_rejections() -> None:
    env = handoff.parse_handoff_envelope({
        "asked_by": "builder",
        "recipient_id": "planner",
        "task_id": "TASK-102",
        "return_to": "reviewer",
        "summary": "Tests passing.",
        "handoff_kind": "return",
    })
    assert env.handoff_kind == "return"
    assert env.return_to == "reviewer"

    for bad in (
        {"asked_by": "", "recipient_id": "b", "task_id": "T", "summary": "ok"},
        {"asked_by": "a", "recipient_id": " ", "task_id": "T", "summary": "ok"},
        {"asked_by": "a", "recipient_id": "b", "task_id": "", "summary": "ok"},
        {"asked_by": "a", "recipient_id": "b", "task_id": "T", "summary": "\x00\x07"},
        {"asked_by": "a", "recipient_id": "b", "task_id": "T", "summary": "ok", "handoff_kind": "chat"},
    ):
        with pytest.raises(ValueError):
            handoff.parse_handoff_envelope(bad)


def test_wait_seconds_and_duration_formatting() -> None:
    now = "2026-12-23T12:00:00Z"
    assert handoff.compute_wait_seconds("2026-12-23T11:59:30Z", now) == 30
    assert handoff.compute_wait_seconds("2026-12-23T13:00:00Z", now) == 0
    assert handoff.compute_wait_seconds("not-a-date", now) == 0
    assert handoff.compute_wait_seconds(None, now) == 0
    assert handoff.format_wait_duration(-5) == "<1m"
    assert handoff.format_wait_duration(59) == "<1m"
    assert handoff.format_wait_duration(720) == "12m"
    assert handoff.format_wait_duration(10800) == "3h"
    assert handoff.format_wait_duration(172800) == "2d"


def test_build_fleet_headline_clear_and_mixed() -> None:
    now = "2026-12-23T12:00:00Z"
    assert handoff.build_fleet_headline([], now_iso=now) == "0 active tasks. Queue is clear."
    tasks = [
        {"status": "working", "claimed_at": "2026-12-23T11:45:00Z"},
        {"status": "working", "claimed_at": "2026-12-23T09:00:00Z"},
        {"status": "review"},
        {"status": "blocked", "tags": "human-hold"},
        {"status": "blocked", "tags": "bug"},
    ]
    headline = handoff.build_fleet_headline(tasks, stalled_after_sec=3600, now_iso=now)
    assert headline == "2 tasks active, 2 waiting on you, 2 blocked, 1 stalled."


def test_format_activity_item_plain_english() -> None:
    now = "2026-12-23T12:00:00Z"
    req = handoff.format_activity_item(
        {
            "id": "ev-1",
            "task_id": "TSK-1",
            "author_id": "orch",
            "recipient_id": "builder",
            "topic": "handoff.request",
            "kind": 1,
            "payload": '{"schema":"handoff.v1","summary":"Wire activity route"}',
            "created_at": "2026-12-23T11:50:00Z",
        },
        now_iso=now,
    )
    assert req["event_kind"] == 1
    assert req["text"] == "orch asked builder: Wire activity route"
    assert req["wait_label"] == "10m"
    assert "{" not in req["text"]

    bad = handoff.format_activity_item(
        {
            "id": "ev-2",
            "author_id": "worker",
            "topic": "stage.review",
            "kind": "invalid",
            "payload": "{not-json",
            "created_at": "2026-12-23T11:59:50Z",
        },
        now_iso=now,
    )
    assert bad["event_kind"] == 1
    assert bad["text"] == "worker posted stage.review"
    assert bad["wait_label"] == "<1m"
