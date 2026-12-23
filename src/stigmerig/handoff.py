"""Pure deterministic handoff envelope, wait formatting, headline, and activity helpers.

Clean-room leaf module with zero database, filesystem, or network imports.
All functions remain pure and bounded for UI and API projection layers.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import re
from typing import Any, Mapping, Optional, Sequence

HANDOFF_SCHEMA = "handoff.v1"
VALID_HANDOFF_KINDS = frozenset({"request", "return"})
SUMMARY_MAX_CHARS = 200
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]+")


@dataclass(frozen=True)
class HandoffEnvelope:
    """Typed, clean-room handoff envelope exchanged between ephemeral agents."""

    asked_by: str
    recipient_id: str
    task_id: str
    return_to: str
    summary: str
    handoff_kind: str = "request"


def _require_nonempty(raw: Mapping[str, Any], key: str) -> str:
    val = str(raw.get(key) or "").strip()
    if not val:
        raise ValueError(f"Handoff field '{key}' must be non-empty")
    return val


def sanitize_handoff_summary(text: Any, *, max_chars: int = SUMMARY_MAX_CHARS) -> str:
    """Strip ASCII control characters, collapse whitespace, and cap length."""
    cleaned = _CONTROL_CHAR_RE.sub(" ", str(text or ""))
    collapsed = " ".join(cleaned.split())
    return collapsed[:max_chars]


def parse_handoff_envelope(raw: Mapping[str, Any]) -> HandoffEnvelope:
    """Validate a raw mapping into a typed HandoffEnvelope."""
    if not isinstance(raw, Mapping):
        raise ValueError("Handoff envelope must be a mapping")
    asked_by = _require_nonempty(raw, "asked_by")
    recipient_id = _require_nonempty(raw, "recipient_id")
    task_id = _require_nonempty(raw, "task_id")
    summary = sanitize_handoff_summary(raw.get("summary"))
    if not summary:
        raise ValueError("Handoff field 'summary' must be non-empty")
    return_to = str(raw.get("return_to") or "").strip() or asked_by
    handoff_kind = str(raw.get("handoff_kind") or "request").strip().lower()
    if handoff_kind not in VALID_HANDOFF_KINDS:
        raise ValueError(f"Invalid handoff_kind: {handoff_kind}")
    return HandoffEnvelope(
        asked_by=asked_by,
        recipient_id=recipient_id,
        task_id=task_id,
        return_to=return_to,
        summary=summary,
        handoff_kind=handoff_kind,
    )


def build_handoff_payload(envelope: HandoffEnvelope) -> dict[str, Any]:
    """Serialize a HandoffEnvelope into a clean-room handoff.v1 payload dict."""
    return {
        "schema": HANDOFF_SCHEMA,
        "asked_by": envelope.asked_by,
        "return_to": envelope.return_to,
        "summary": envelope.summary,
        "handoff_kind": envelope.handoff_kind,
    }


def parse_utc_iso(ts_iso: Optional[str]) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp string into an aware UTC datetime."""
    if not isinstance(ts_iso, str):
        return None
    raw = ts_iso.strip()
    if not raw:
        return None
    if raw.endswith(("Z", "z")):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_wait_seconds(
    ts_iso: Optional[str],
    now_iso: Optional[str] = None,
) -> int:
    """Compute non-negative elapsed seconds since ts_iso (0 on missing/invalid)."""
    start = parse_utc_iso(ts_iso)
    if start is None:
        return 0
    now = parse_utc_iso(now_iso) if now_iso is not None else datetime.now(timezone.utc)
    if now is None:
        return 0
    delta = int((now - start).total_seconds())
    return delta if delta > 0 else 0


def format_wait_duration(seconds: int) -> str:
    """Format elapsed seconds into a compact human-readable wait label."""
    secs = max(0, int(seconds))
    if secs < 60:
        return "<1m"
    if secs < 3600:
        return f"{secs // 60}m"
    if secs < 86400:
        return f"{secs // 3600}h"
    return f"{secs // 86400}d"


def _is_waiting_on_human(status: str, tags_raw: Any) -> bool:
    if status in ("review", "human_hold"):
        return True
    if status != "blocked":
        return False
    tags = {t.strip().lower() for t in str(tags_raw or "").split(",") if t.strip()}
    return "human-hold" in tags


def _classify_headline_counts(
    tasks: Sequence[Mapping[str, Any]],
    stalled_after_sec: int,
    now_iso: Optional[str],
) -> tuple[int, int, int, int]:
    active = waiting = blocked = stalled = 0
    for task in tasks:
        status = str(task.get("status") or "").strip().lower()
        if status == "working":
            active += 1
            ref_ts = task.get("claimed_at") or task.get("updated_at") or task.get("created_at")
            if compute_wait_seconds(str(ref_ts or ""), now_iso=now_iso) >= stalled_after_sec:
                stalled += 1
        elif status in ("blocked", "human_hold"):
            blocked += 1
        if _is_waiting_on_human(status, task.get("tags")):
            waiting += 1
    return active, waiting, blocked, stalled


def build_fleet_headline(
    tasks: Sequence[Mapping[str, Any]],
    *,
    stalled_after_sec: int = 3600,
    now_iso: Optional[str] = None,
) -> str:
    """Build a deterministic plain-English fleet status headline sentence."""
    active, waiting, blocked, stalled = _classify_headline_counts(
        tasks, stalled_after_sec, now_iso
    )
    if active == 0 and waiting == 0 and blocked == 0:
        return "0 active tasks. Queue is clear."
    noun = "task" if active == 1 else "tasks"
    parts = [f"{active} {noun} active"]
    if waiting:
        parts.append(f"{waiting} waiting on you")
    if blocked:
        parts.append(f"{blocked} blocked")
    if stalled:
        parts.append(f"{stalled} stalled")
    return ", ".join(parts) + "."


def _parse_payload_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        return dict(raw)
    if isinstance(raw, str) and raw.strip().startswith("{"):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        return dict(parsed) if isinstance(parsed, dict) else {}
    return {}


def _format_activity_text(event: Mapping[str, Any], payload: Mapping[str, Any]) -> str:
    topic = str(event.get("topic") or "event").strip()
    author = str(event.get("author_id") or "agent").strip()
    recipient = str(event.get("recipient_id") or "").strip()
    summary = sanitize_handoff_summary(payload.get("summary") or payload.get("detail") or "")
    if topic in ("handoff.request", "handoff.return"):
        verb = "asked" if topic == "handoff.request" else "returned to"
        target = recipient or str(payload.get("return_to") or "queue")
        base = f"{author} {verb} {target}"
        return f"{base}: {summary}" if summary else base
    if summary:
        return f"{author} ({topic}): {summary}"
    stage = sanitize_handoff_summary(payload.get("stage") or "", max_chars=48)
    if stage:
        return f"{author} moved to {stage}"
    return f"{author} posted {topic}"


def format_activity_item(
    event: Mapping[str, Any],
    *,
    now_iso: Optional[str] = None,
) -> dict[str, Any]:
    """Project an agent_events row into a plain-English activity feed item."""
    payload = _parse_payload_dict(event.get("payload"))
    created_at = str(event.get("created_at") or "")
    raw_kind = event.get("kind")
    try:
        event_kind = int(raw_kind) if raw_kind is not None and not isinstance(raw_kind, bool) else 1
    except (TypeError, ValueError):
        event_kind = 1
    wait_sec = compute_wait_seconds(created_at, now_iso=now_iso)
    return {
        "id": str(event.get("id") or ""),
        "task_id": event.get("task_id"),
        "author_id": str(event.get("author_id") or ""),
        "recipient_id": event.get("recipient_id"),
        "topic": str(event.get("topic") or ""),
        "event_kind": event_kind,
        "text": _format_activity_text(event, payload),
        "created_at": created_at,
        "wait_label": format_wait_duration(wait_sec),
    }
