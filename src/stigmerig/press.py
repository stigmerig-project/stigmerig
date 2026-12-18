"""Pure deterministic three-tier Press digest builder (Post -> Journal -> Front Page)."""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, Mapping, Optional, Sequence

from stigmerig.rules import SCHEMA_VERSION, classify_wait_state


def _parse_event_payload(raw: Any) -> Dict[str, Any]:
    if isinstance(raw, Mapping):
        return dict(raw)
    if isinstance(raw, str) and raw.strip().startswith("{"):
        try:
            parsed = json.loads(raw)
            return dict(parsed) if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def _extract_post_receipt(events: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    summary = ""
    tradeoffs: list[str] = []
    closure_reason: Optional[str] = None
    gate_receipt: Optional[Dict[str, Any]] = None
    diff_metrics: Dict[str, Any] = {}
    for ev in reversed(list(events)):
        payload = _parse_event_payload(ev.get("payload") or ev.get("message"))
        if not summary and isinstance(payload.get("summary"), str):
            summary = payload["summary"].strip()
        if not tradeoffs and isinstance(payload.get("tradeoffs"), list):
            tradeoffs = [str(x).strip() for x in payload["tradeoffs"] if str(x).strip()][:3]
        if closure_reason is None and isinstance(payload.get("closure_reason"), str):
            closure_reason = payload["closure_reason"].strip()
        if gate_receipt is None and isinstance(payload.get("gate_receipt"), Mapping):
            gate_receipt = dict(payload["gate_receipt"])
        if not diff_metrics and isinstance(payload.get("diff_metrics"), Mapping):
            diff_metrics = dict(payload["diff_metrics"])
    return {
        "summary": summary,
        "tradeoffs": tradeoffs,
        "closure_reason": closure_reason,
        "gate_receipt": gate_receipt,
        "diff_metrics": diff_metrics,
    }


def _render_post_markdown(post: Mapping[str, Any]) -> str:
    lines = [f"### {post['task_id']}: {post['title']} (`{post['status']}`)"]
    if post["summary"]:
        lines.append(post["summary"])
    if post["tradeoffs"]:
        lines.append("Tradeoffs: " + "; ".join(post["tradeoffs"]))
    if post["audit_hash"]:
        lines.append(f"Audit Hash: `{post['audit_hash'][:16]}`")
    return "\n".join(lines)


def build_post_digest(
    task: Mapping[str, Any],
    events: Sequence[Mapping[str, Any]],
    audit_hash: Optional[str] = None,
    *,
    repo_id: str = "",
) -> Dict[str, Any]:
    """Build deterministic Post-level digest for a single task."""
    receipt = _extract_post_receipt(events)
    tags = [t.strip() for t in str(task.get("tags") or "").split(",") if t.strip()]
    raw_status = str(task.get("status") or "todo").strip().lower()
    post: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tier": "post",
        "repo_id": repo_id,
        "task_id": str(task.get("id") or ""),
        "parent_id": task.get("parent_id"),
        "title": str(task.get("title") or ""),
        "status": raw_status,
        "wait_state": classify_wait_state(raw_status, tags),
        "summary": receipt["summary"] or f"Task {task.get('id', '')} ({raw_status}).",
        "tradeoffs": receipt["tradeoffs"],
        "closure_reason": receipt["closure_reason"],
        "gate_receipt": receipt["gate_receipt"],
        "diff_metrics": receipt["diff_metrics"],
        "audit_hash": audit_hash,
    }
    post["markdown"] = _render_post_markdown(post)
    return post


def _count_statuses(posts: Sequence[Mapping[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {"total": len(posts), "done": 0, "review": 0, "waiting_human": 0, "blocked": 0}
    for post in posts:
        st = str(post.get("status") or "")
        if st in ("done", "cancelled", "canceled", "archived"):
            counts["done"] += 1
        elif st == "review":
            counts["review"] += 1
        elif st == "blocked":
            counts["blocked"] += 1
        if post.get("wait_state") == "waiting_human":
            counts["waiting_human"] += 1
    return counts


def build_journal_digest(
    epic: Mapping[str, Any],
    children: Sequence[Mapping[str, Any]],
    events_by_task: Mapping[str, Sequence[Mapping[str, Any]]],
    friction_entries: Sequence[Mapping[str, Any]],
    *,
    repo_id: str = "",
) -> Dict[str, Any]:
    """Build deterministic Journal-level digest rolling up one epic."""
    posts = [
        build_post_digest(ch, events_by_task.get(str(ch.get("id") or ""), ()), repo_id=repo_id)
        for ch in children
    ]
    child_ids = {p["task_id"] for p in posts}
    relevant_friction = [
        dict(f) for f in friction_entries if str(f.get("task_id") or "") in child_ids
    ]
    open_follow_ups = [
        p["task_id"]
        for p in posts
        if p["task_id"].startswith("FU-") and p["status"] not in ("done", "cancelled", "canceled", "archived")
    ]
    counts = _count_statuses(posts)
    epic_id = str(epic.get("id") or "")
    title = str(epic.get("title") or epic_id)
    md_lines = [
        f"## {epic_id}: {title}",
        f"- Done: {counts['done']}/{counts['total']} | Review: {counts['review']} | Waiting Human: {counts['waiting_human']}",
    ]
    for post in posts:
        md_lines.append(f"- **{post['task_id']}** ({post['status']}): {post['summary']}")
    return {
        "schema_version": SCHEMA_VERSION,
        "tier": "journal",
        "repo_id": repo_id,
        "epic_id": epic_id,
        "title": title,
        "counts": counts,
        "posts": posts,
        "open_follow_ups": open_follow_ups,
        "friction_notes": relevant_friction,
        "markdown": "\n".join(md_lines),
    }


def _split_epics_and_leaves(
    visible_tasks: Sequence[Mapping[str, Any]],
) -> tuple[list[Mapping[str, Any]], dict[str, list[Mapping[str, Any]]], list[Mapping[str, Any]]]:
    parent_ids = {str(t.get("parent_id") or "") for t in visible_tasks if t.get("parent_id")}
    epics: list[Mapping[str, Any]] = []
    by_epic: dict[str, list[Mapping[str, Any]]] = {}
    unassigned: list[Mapping[str, Any]] = []
    epic_ids: set[str] = set()
    for t in visible_tasks:
        tid = str(t.get("id") or "")
        tags = {x.strip().lower() for x in str(t.get("tags") or "").split(",") if x.strip()}
        if tid in parent_ids or "epic" in tags or t.get("archetype") == "stigmerig_coordinator":
            epics.append(t)
            epic_ids.add(tid)
    for t in visible_tasks:
        tid = str(t.get("id") or "")
        if tid in epic_ids:
            continue
        pid = str(t.get("parent_id") or "")
        if pid in epic_ids:
            by_epic.setdefault(pid, []).append(t)
        else:
            unassigned.append(t)
    return epics, by_epic, unassigned


def build_front_page_digest(
    tasks: Sequence[Mapping[str, Any]],
    events_by_task: Mapping[str, Sequence[Mapping[str, Any]]],
    friction_entries: Sequence[Mapping[str, Any]],
    telemetry_summary: Mapping[str, Any],
    task_filter: Optional[Callable[[Mapping[str, Any]], bool]] = None,
    *,
    repo_id: str = "",
) -> Dict[str, Any]:
    """Build airgap-filtered Front Page digest across all visible epics and tasks."""
    visible = [t for t in tasks if task_filter is None or task_filter(t)]
    visible_ids = {str(t.get("id") or "") for t in visible}
    visible_friction = [dict(f) for f in friction_entries if str(f.get("task_id") or "") in visible_ids]
    epics, by_epic, unassigned_raw = _split_epics_and_leaves(visible)

    journals = [
        build_journal_digest(ep, by_epic.get(str(ep.get("id") or ""), []), events_by_task, visible_friction, repo_id=repo_id)
        for ep in epics
    ]
    unassigned_posts = [
        build_post_digest(t, events_by_task.get(str(t.get("id") or ""), ()), repo_id=repo_id)
        for t in unassigned_raw
    ]
    needs_you_count = sum(
        1 for t in visible if str(t.get("status") or "").lower() in ("review", "blocked")
    )
    headline = {
        "visible_tasks": len(visible),
        "epics": len(journals),
        "needs_you": needs_you_count,
        "friction_count": len(visible_friction),
        "audit_chain_ok": telemetry_summary.get("audit_chain_ok"),
    }
    md_lines = [
        f"# Front Page ({repo_id or 'local'})",
        f"- Visible Tasks: {headline['visible_tasks']} | Epics: {headline['epics']} | Needs You: {needs_you_count}",
    ]
    for j in journals:
        md_lines.append(j["markdown"])
    return {
        "schema_version": SCHEMA_VERSION,
        "tier": "front_page",
        "repo_id": repo_id,
        "headline_counts": headline,
        "needs_you_count": needs_you_count,
        "journals": journals,
        "unassigned_posts": unassigned_posts,
        "markdown": "\n\n".join(md_lines),
    }
