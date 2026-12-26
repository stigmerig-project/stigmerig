"""Pure deterministic three-tier Press digest builder (Post -> Journal -> Front Page)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any, Callable, Dict, Mapping, Optional, Sequence

from stigmerig.rules import SCHEMA_VERSION, classify_wait_state

_TERMINAL_STATUSES = frozenset({"done", "cancelled", "canceled", "archived"})
_STALE_WINDOW_SEC = 86400
_AT_RISK_LIMIT = 4
_PERSONAL_TAGS = frozenset({"personal", "private", "restricted"})
_SENTINEL_TAGS = frozenset({"sentinel"})
_SENTINEL_FILENAME_CF = "do_not_read_unless_requested.md"
_AIRGAP_SEGMENTS = frozenset({"restricted", "personal"})


def _parse_press_tags(raw_tags: Any) -> set[str]:
    if isinstance(raw_tags, (list, tuple, set, frozenset)):
        return {str(x).strip().casefold() for x in raw_tags if str(x).strip()}
    return {x.strip().casefold() for x in str(raw_tags or "").split(",") if x.strip()}


def _has_airgap_text(value: Any, *, check_segments: bool, allow_personal: bool, allow_sentinel: bool) -> bool:
    if not isinstance(value, str) or not value:
        return False
    norm = value.replace("\\", "/").casefold()
    if not allow_sentinel and _SENTINEL_FILENAME_CF in norm:
        return True
    if allow_personal:
        return False
    if "restricted/" in norm or "personal/" in norm:
        return True
    if check_segments:
        return any(seg in _AIRGAP_SEGMENTS for seg in norm.split("/") if seg)
    return False


def _is_visible_press_task(
    task: Mapping[str, Any],
    *,
    allow_personal: bool = False,
    allow_sentinel: bool = False,
) -> bool:
    """Return True when task is free of sentinel and (unless allowed) personal/restricted markers."""
    tags = _parse_press_tags(task.get("tags"))
    if not allow_sentinel and (tags & _SENTINEL_TAGS):
        return False
    if not allow_personal and (tags & _PERSONAL_TAGS):
        return False
    for field in ("context_path", "path", "title"):
        if _has_airgap_text(
            task.get(field),
            check_segments=(field != "title"),
            allow_personal=allow_personal,
            allow_sentinel=allow_sentinel,
        ):
            return False
    return True


def _compose_press_filter(
    task_filter: Optional[Callable[[Mapping[str, Any]], bool]],
    *,
    allow_personal: bool = False,
) -> Callable[[Mapping[str, Any]], bool]:
    def _effective(task: Mapping[str, Any]) -> bool:
        if not _is_visible_press_task(task, allow_personal=allow_personal):
            return False
        return True if task_filter is None else bool(task_filter(task))

    return _effective


def _parse_iso_utc(raw: Any) -> Optional[datetime]:
    if not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _task_age_seconds(task: Mapping[str, Any], now_dt: datetime) -> int:
    dt = _parse_iso_utc(task.get("updated_at") or task.get("created_at"))
    if dt is None:
        return 0
    return max(0, int((now_dt - dt).total_seconds()))


def _is_recent_terminal(task: Mapping[str, Any], now_dt: datetime) -> tuple[bool, bool]:
    upd = _parse_iso_utc(task.get("updated_at"))
    if upd is None:
        return False, False
    return True, int((now_dt - upd).total_seconds()) <= _STALE_WINDOW_SEC


def _is_waiting_human(status: str, tags_raw: Any) -> bool:
    tags = [t.strip() for t in str(tags_raw or "").split(",") if t.strip()]
    return classify_wait_state(status, tags) == "waiting_human" or status == "review"


def _collect_since_yesterday(visible: Sequence[Mapping[str, Any]], now_dt: datetime) -> Dict[str, Any]:
    finished_recent = finished_all = open_cnt = waiting = parsed_term = 0
    repos = {str(t.get("repo_id") or "").strip() for t in visible if str(t.get("repo_id") or "").strip()}
    for task in visible:
        st = str(task.get("status") or "").strip().lower()
        if st in _TERMINAL_STATUSES:
            finished_all += 1
            has_ts, is_recent = _is_recent_terminal(task, now_dt)
            parsed_term += int(has_ts)
            finished_recent += int(is_recent)
        else:
            open_cnt += 1
        waiting += int(_is_waiting_human(st, task.get("tags")))
    fallback = finished_all > 0 and parsed_term == 0
    return {
        "finished": finished_all if fallback else finished_recent,
        "open": open_cnt,
        "projects": len(repos) if repos else (1 if visible else 0),
        "waiting_on_you": waiting,
        "window_fallback": fallback,
    }


def _collect_at_risk(visible: Sequence[Mapping[str, Any]], now_dt: datetime) -> list[Dict[str, str]]:
    urgent: list[Dict[str, str]] = []
    stale: list[Dict[str, str]] = []
    for task in visible:
        st = str(task.get("status") or "").strip().lower()
        tid = str(task.get("id") or "")
        title = str(task.get("title") or tid)
        if st in ("blocked", "human_hold"):
            reason = "Human hold" if st == "human_hold" else "Blocked"
            urgent.append({"task_id": tid, "title": title, "reason": reason, "status": st})
        elif st in ("working", "review") and _task_age_seconds(task, now_dt) >= _STALE_WINDOW_SEC:
            stale.append({"task_id": tid, "title": title, "reason": f"Stale in {st} (>=24h)", "status": st})
    return (urgent + stale)[:_AT_RISK_LIMIT]


def _compute_studio_brief(
    visible: Sequence[Mapping[str, Any]],
    *,
    now_iso: Optional[str] = None,
) -> Dict[str, Any]:
    now_dt = _parse_iso_utc(now_iso) or datetime.now(timezone.utc)
    return {
        "since_yesterday": _collect_since_yesterday(visible, now_dt),
        "at_risk": _collect_at_risk(visible, now_dt),
    }


def _render_front_page_markdown(
    repo_id: str,
    headline: Mapping[str, Any],
    posture: tuple[str, Mapping[str, Any], Mapping[str, Any]],
    journals: Sequence[Mapping[str, Any]],
    at_risk: Sequence[Mapping[str, Any]],
) -> str:
    budget_state, esc_posture, witness_posture = posture
    md_lines = [
        f"# Front Page ({repo_id or 'local'})",
        f"- Visible Tasks: {headline['visible_tasks']} | Epics: {headline['epics']} | Needs You: {headline['needs_you']}",
        f"- Budget: {budget_state} | Escalation: {esc_posture['status']} | Witness: {witness_posture['status']}",
    ]
    if at_risk:
        summary = "; ".join(f"{item['task_id']} ({item['reason']})" for item in at_risk)
        md_lines.append(f"- AT RISK: {summary}")
    for j in journals:
        md_lines.append(j["markdown"])
    return "\n\n".join(md_lines)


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


def apply_front_page_limit(digest: Mapping[str, Any], limit: Optional[int]) -> Dict[str, Any]:
    """Cap a Front Page digest to top N active/needs-you epics (Cowan 4-chunk cap)."""
    if limit is None:
        return {**dict(digest), "truncated_epics": 0}
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    journals = list(digest.get("journals") or ())
    if limit == 0 or len(journals) <= limit:
        return {**dict(digest), "truncated_epics": 0}
    ranked = sorted(
        journals,
        key=lambda j: (
            -(int(j["counts"]["waiting_human"]) + int(j["counts"]["review"]) + int(j["counts"]["blocked"])),
            -int(j["counts"]["total"] - j["counts"]["done"]),
        ),
    )
    kept = ranked[:limit]
    truncated = len(ranked) - limit
    headline = dict(digest.get("headline_counts") or {})
    md_lines = [
        f"# Front Page ({digest.get('repo_id') or 'local'})",
        f"- Visible Tasks: {headline.get('visible_tasks', 0)} | Epics: {headline.get('epics', len(journals))} | Needs You: {digest.get('needs_you_count', 0)}",
        *[j["markdown"] for j in kept],
        f"_(+{truncated} more epics; omit --limit to view all)_",
    ]
    return {**dict(digest), "journals": kept, "truncated_epics": truncated, "markdown": "\n\n".join(md_lines)}


def compact_front_page_json(
    digest: Mapping[str, Any],
    *,
    include_markdown: bool = False,
    include_posts: bool = False,
) -> Dict[str, Any]:
    """Return a compact JSON copy of a front_page digest omitting markdown/posts by default."""
    out = dict(digest)
    if not include_markdown:
        out.pop("markdown", None)
    if not include_posts:
        out.pop("unassigned_posts", None)
    raw_journals = out.get("journals")
    if isinstance(raw_journals, list):
        compact_journals: list[Dict[str, Any]] = []
        for entry in raw_journals:
            if not isinstance(entry, Mapping):
                continue
            j_copy = dict(entry)
            if not include_markdown:
                j_copy.pop("markdown", None)
            if not include_posts:
                j_copy.pop("posts", None)
            compact_journals.append(j_copy)
        out["journals"] = compact_journals
    return out


def _extract_front_page_posture(telemetry_summary: Mapping[str, Any]) -> tuple[str, Dict[str, Any], Dict[str, Any]]:
    raw_b = telemetry_summary.get("budget_status")
    b_state = str(raw_b.get("status") or "unconfigured") if isinstance(raw_b, Mapping) else str(raw_b or "unconfigured")
    raw_e = telemetry_summary.get("escalation_posture")
    if isinstance(raw_e, Mapping):
        esc = {
            "status": str(raw_e.get("status") or "unknown"),
            "degraded": bool(raw_e.get("degraded", False)),
            "policy_lock_configured": bool(raw_e.get("policy_lock_configured", False)),
            "require_verified_principal": bool(raw_e.get("require_verified_principal", False)),
            "policy_sha256_prefix": str(raw_e.get("policy_sha256_prefix") or "")[:16],
        }
    else:
        esc = {"status": "unknown", "degraded": True, "policy_lock_configured": False, "require_verified_principal": False, "policy_sha256_prefix": ""}
    raw_w = telemetry_summary.get("witness_posture")
    if isinstance(raw_w, Mapping):
        raw_status = raw_w.get("status")
        w_status = raw_status if isinstance(raw_status, str) and raw_status in {"signed_git_tag", "unanchored_local", "invalid"} else "unanchored_local"
        raw_anchor = raw_w.get("anchor")
        w_anchor = raw_anchor if isinstance(raw_anchor, str) and bool(raw_anchor.strip()) and raw_anchor.isprintable() else None
        witness = {
            "status": w_status,
            "witness_verified": raw_w.get("witness_verified") is True,
            "anchor_signed": raw_w.get("anchor_signed") is True,
            "prefix_only": raw_w.get("prefix_only") is True,
            "anchor": w_anchor,
        }
    else:
        witness = {"status": "unanchored_local", "witness_verified": False, "anchor_signed": False, "prefix_only": False, "anchor": None}
    return b_state, esc, witness


def build_front_page_digest(
    tasks: Sequence[Mapping[str, Any]],
    events_by_task: Mapping[str, Sequence[Mapping[str, Any]]],
    friction_entries: Sequence[Mapping[str, Any]],
    telemetry_summary: Mapping[str, Any],
    task_filter: Optional[Callable[[Mapping[str, Any]], bool]] = None,
    *,
    repo_id: str = "",
    **kwargs: Any,
) -> Dict[str, Any]:
    """Build airgap-filtered Front Page digest across all visible epics and tasks (supports allow_personal: bool = False)."""
    allow_personal = bool(kwargs.pop("allow_personal", False))
    if kwargs:
        raise TypeError(f"build_front_page_digest() got an unexpected keyword argument {next(iter(kwargs))!r}")
    effective_filter = _compose_press_filter(task_filter, allow_personal=allow_personal)
    visible = [t for t in tasks if effective_filter(t)]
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
    budget_state, esc_posture, witness_posture = _extract_front_page_posture(telemetry_summary)
    studio_brief = _compute_studio_brief(visible)
    markdown = _render_front_page_markdown(
        repo_id, headline, (budget_state, esc_posture, witness_posture), journals, studio_brief["at_risk"]
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "tier": "front_page",
        "repo_id": repo_id,
        "headline_counts": headline,
        "needs_you_count": needs_you_count,
        "budget_status": budget_state,
        "escalation_posture": esc_posture,
        "witness_posture": witness_posture,
        "studio_brief": studio_brief,
        "journals": journals,
        "unassigned_posts": unassigned_posts,
        "markdown": markdown,
    }


def _rank_epic_entry(entry: Mapping[str, Any]) -> tuple[int, int]:
    counts = entry.get("counts") or {}
    urgent = int(counts.get("waiting_human") or 0) + int(counts.get("review") or 0) + int(counts.get("blocked") or 0)
    remaining = int(counts.get("total") or 0) - int(counts.get("done") or 0)
    return (-urgent, -remaining)


_POLICY_RANK: dict[str, int] = {"PASS": 0, "WARN": 1, "FAIL": 2}
_BUDGET_RANK: dict[str, int] = {"unconfigured": 0, "ok": 1, "downgrade": 2, "halt": 3, "error": 4}
_ESCALATION_RANK: dict[str, int] = {"locked": 0, "default": 1, "invalid": 2}


def _normalize_repo_governance(digest: Mapping[str, Any]) -> tuple[str, int]:
    raw_status = str(digest.get("policy_status") or "FAIL").upper()
    status = raw_status if raw_status in _POLICY_RANK else "FAIL"
    raw_deny = digest.get("mcp_rbac_deny")
    deny = int(raw_deny) if isinstance(raw_deny, int) and not isinstance(raw_deny, bool) and raw_deny >= 0 else 0
    return status, deny


def _normalize_repo_budget(digest: Mapping[str, Any]) -> str:
    raw = digest.get("budget_status")
    if isinstance(raw, Mapping):
        raw = raw.get("status")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return "unconfigured"
    if not isinstance(raw, str):
        return "error"
    norm = raw.strip().lower()
    return norm if norm in _BUDGET_RANK else "error"


def _normalize_repo_escalation(digest: Mapping[str, Any]) -> tuple[str, bool, bool]:
    raw = digest.get("escalation_posture")
    if raw is None:
        return "default", False, False
    if isinstance(raw, Mapping):
        lock_cfg = bool(raw.get("policy_lock_configured", False))
        req_vp = bool(raw.get("require_verified_principal", False))
        raw_st = raw.get("status")
        norm = raw_st.strip().lower() if isinstance(raw_st, str) else ""
        if norm == "unknown":
            return "default", lock_cfg, req_vp
        if norm in _ESCALATION_RANK and not (bool(raw.get("degraded", False)) and norm != "invalid"):
            return norm, lock_cfg, req_vp
        return "invalid", lock_cfg, req_vp
    if isinstance(raw, str) and raw.strip().lower() in _ESCALATION_RANK:
        return raw.strip().lower(), False, False
    return "invalid", False, False


def _build_federated_repo_row(d: Mapping[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    hc = d.get("headline_counts") or {}
    rid = str(d.get("repo_id") or "local")
    p_status, rbac_deny = _normalize_repo_governance(d)
    e_status, lock_cfg, req_vp = _normalize_repo_escalation(d)
    row = {
        "repo_id": rid,
        "visible_tasks": int(hc.get("visible_tasks") or 0),
        "epics": int(hc.get("epics") or 0),
        "needs_you": int(hc.get("needs_you") or 0),
        "audit_chain_ok": hc.get("audit_chain_ok"),
        "policy_status": p_status,
        "budget_status": _normalize_repo_budget(d),
        "escalation_status": e_status,
        "policy_lock_configured": lock_cfg,
        "require_verified_principal": req_vp,
        "mcp_rbac_deny": rbac_deny,
    }
    epics = [{**dict(j), "repo_id": rid} for j in (d.get("journals") or ())]
    return row, epics


def _collect_federated_repos(
    repo_digests: Sequence[Mapping[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    repos_summary: list[dict[str, Any]] = []
    all_epics: list[dict[str, Any]] = []
    total_tasks = total_needs_you = total_rbac_deny = lock_n = vp_n = 0
    all_chains_ok = bool(repo_digests)
    worst_policy = "PASS" if repo_digests else "FAIL"
    worst_budget = "unconfigured"
    worst_escalation = "locked" if repo_digests else "invalid"
    for d in repo_digests:
        row, epics = _build_federated_repo_row(d)
        all_chains_ok = all_chains_ok and (row["audit_chain_ok"] is True)
        if _POLICY_RANK[row["policy_status"]] > _POLICY_RANK[worst_policy]:
            worst_policy = row["policy_status"]
        if _BUDGET_RANK[row["budget_status"]] > _BUDGET_RANK[worst_budget]:
            worst_budget = row["budget_status"]
        if _ESCALATION_RANK[row["escalation_status"]] > _ESCALATION_RANK[worst_escalation]:
            worst_escalation = row["escalation_status"]
        total_rbac_deny += row["mcp_rbac_deny"]
        total_tasks += row["visible_tasks"]
        total_needs_you += row["needs_you"]
        lock_n += int(row["policy_lock_configured"])
        vp_n += int(row["require_verified_principal"])
        repos_summary.append(row)
        all_epics.extend(epics)
    rollup = {
        "total_tasks": total_tasks,
        "total_needs_you": total_needs_you,
        "all_chains_ok": all_chains_ok,
        "policy_status": worst_policy,
        "budget_status": worst_budget,
        "escalation_status": worst_escalation,
        "policy_lock_configured_count": lock_n,
        "require_verified_principal_count": vp_n,
        "mcp_rbac_deny": total_rbac_deny,
    }
    return repos_summary, all_epics, rollup


def _render_federated_markdown(
    headline: Mapping[str, Any],
    kept: Sequence[Mapping[str, Any]],
    truncated: int,
    skipped_count: int,
    rollup: Optional[Mapping[str, Any]] = None,
) -> str:
    r = rollup or {}
    policy_status = str(r.get("policy_status") or "FAIL")
    budget_status = str(r.get("budget_status") or "unconfigured")
    esc_status = str(r.get("escalation_status") or "default")
    lock_n = int(r.get("policy_lock_configured_count") or 0)
    vp_n = int(r.get("require_verified_principal_count") or 0)
    total_r = int(headline.get("total_repos") or 0)
    mcp_rbac_deny = int(r.get("mcp_rbac_deny") or 0)
    md_lines = [
        "# Federated Front Page",
        f"- Repos: {total_r} | Tasks: {headline['total_visible_tasks']} | Needs You: {headline['total_needs_you']} | Audit Chains OK: `{headline['all_audit_chains_ok']}` | Policy: `{policy_status}` | Budget: `{budget_status}` | Escalation: `{esc_status}` (locks={lock_n}/{total_r}, verified_principal={vp_n}/{total_r}) | MCP RBAC Deny: {mcp_rbac_deny}",
    ]
    for ep in kept:
        cnt = ep.get("counts") or {}
        md_lines.append(f"- **[{ep['repo_id']}] {ep['epic_id']}**: {ep['title']} ({cnt.get('done', 0)}/{cnt.get('total', 0)} done, review={cnt.get('review', 0)})")
    if truncated > 0:
        md_lines.append(f"_(+{truncated} more epics across federated repos)_")
    if skipped_count > 0:
        md_lines.append(f"- Skipped Repos: {skipped_count}")
    return "\n".join(md_lines)


FEDERATED_SNAPSHOT_SCHEMA: str = "stigmerig.press.federated.v1"


def _build_federated_cowan_chunks(
    headline: Mapping[str, Any],
    policy_status: str,
    budget_status: str,
    escalation_status: str,
    counts: tuple[int, int, int, int, int],
) -> list[str]:
    lock_n, total_r, rbac_deny, kept_n, extra_n = counts
    return [
        f"Fleet: {total_r} repos, {headline.get('total_visible_tasks', 0)} tasks, {headline.get('total_needs_you', 0)} needs you",
        f"Governance: audit_ok={headline.get('all_audit_chains_ok')}, policy={policy_status}, budget={budget_status}",
        f"Access: escalation={escalation_status} (locks={lock_n}/{total_r}), rbac_deny={rbac_deny}",
        f"Epics: {kept_n} shown" + (f", {extra_n} truncated/skipped" if extra_n > 0 else ""),
    ]


def _compute_federated_snapshot_digest(payload: Mapping[str, Any]) -> str:
    import hashlib

    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _is_visible_press_repo(digest: Mapping[str, Any], *, allow_personal: bool = False) -> bool:
    if not _is_visible_press_task(digest, allow_personal=allow_personal):
        return False
    for field in ("repo_id", "rig_dir"):
        if _has_airgap_text(digest.get(field), check_segments=True, allow_personal=allow_personal, allow_sentinel=False):
            return False
    return True


def _filter_journal_entry(
    journal: Any,
    effective_filter: Callable[[Mapping[str, Any]], bool],
) -> Optional[dict[str, Any]]:
    if not isinstance(journal, Mapping) or not effective_filter(journal):
        return None
    j_copy = dict(journal)
    raw_posts = journal.get("posts")
    if isinstance(raw_posts, Sequence) and not isinstance(raw_posts, (str, bytes)):
        j_copy["posts"] = [dict(p) for p in raw_posts if isinstance(p, Mapping) and effective_filter(p)]
    return j_copy


def _filter_federated_digest(
    digest: Mapping[str, Any],
    effective_filter: Callable[[Mapping[str, Any]], bool],
) -> dict[str, Any]:
    filtered = dict(digest)
    raw_journals = digest.get("journals")
    if not isinstance(raw_journals, Sequence) or isinstance(raw_journals, (str, bytes)):
        return filtered
    kept_journals = [j for raw in raw_journals if (j := _filter_journal_entry(raw, effective_filter)) is not None]
    filtered["journals"] = kept_journals
    dropped_j = len(raw_journals) - len(kept_journals)
    if dropped_j > 0 and isinstance(digest.get("headline_counts"), Mapping):
        hc = dict(digest["headline_counts"])
        hc["epics"] = max(0, int(hc.get("epics") or 0) - dropped_j)
        filtered["headline_counts"] = hc
    return filtered


def build_federated_press_digest(
    repo_digests: Sequence[Mapping[str, Any]],
    *,
    limit: Optional[int] = 4,
    skipped_repos: Sequence[Mapping[str, str]] = (),
    task_filter: Optional[Callable[[Mapping[str, Any]], bool]] = None,
    allow_personal: bool = False,
) -> Dict[str, Any]:
    """Aggregate multiple repo Front Page digests into one Cowan-bounded federated digest."""
    if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 0):
        raise ValueError("limit must be a non-negative integer")
    effective_filter = _compose_press_filter(task_filter, allow_personal=allow_personal)
    visible_digests = [
        _filter_federated_digest(d, effective_filter)
        for d in repo_digests
        if _is_visible_press_repo(d, allow_personal=allow_personal)
    ]
    repos_summary, all_epics, rollup = _collect_federated_repos(visible_digests)
    all_epics.sort(key=lambda e: (_rank_epic_entry(e), str(e.get("repo_id") or ""), str(e.get("epic_id") or "")))
    capped = limit is not None and limit > 0
    truncated = max(0, len(all_epics) - limit) if capped else 0
    kept = all_epics[:limit] if capped else all_epics
    headline = {
        "total_repos": len(repos_summary),
        "total_visible_tasks": rollup["total_tasks"],
        "total_needs_you": rollup["total_needs_you"],
        "all_audit_chains_ok": rollup["all_chains_ok"],
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "tier": "federated_front_page",
        "headline_counts": headline,
        "policy_status": rollup["policy_status"],
        "budget_status": rollup["budget_status"],
        "escalation_posture": {
            "status": rollup["escalation_status"],
            "degraded": rollup["escalation_status"] == "invalid",
            "policy_lock_configured_count": rollup["policy_lock_configured_count"],
            "require_verified_principal_count": rollup["require_verified_principal_count"],
            "repo_count": len(repos_summary),
        },
        "mcp_rbac_deny": rollup["mcp_rbac_deny"],
        "repos": repos_summary,
        "top_epics": kept,
        "truncated_epics": truncated,
        "skipped_repos": [dict(s) for s in skipped_repos],
        "markdown": _render_federated_markdown(headline, kept, truncated, len(skipped_repos), rollup),
    }


def _canonicalize_snapshot_lists(
    digest: Mapping[str, Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    import copy

    raw_repos = (copy.deepcopy(dict(r)) for r in (digest.get("repos") or ()) if isinstance(r, Mapping))
    repos = sorted(raw_repos, key=lambda r: str(r.get("repo_id") or ""))
    raw_epics = (copy.deepcopy(dict(e)) for e in (digest.get("top_epics") or ()) if isinstance(e, Mapping))
    epics = sorted(
        raw_epics,
        key=lambda e: (_rank_epic_entry(e), str(e.get("repo_id") or ""), str(e.get("epic_id") or "")),
    )
    raw_skipped = (copy.deepcopy(dict(s)) for s in (digest.get("skipped_repos") or ()) if isinstance(s, Mapping))
    skipped = sorted(raw_skipped, key=lambda s: (str(s.get("rig_dir") or ""), str(s.get("reason") or "")))
    return repos, epics, skipped


_ALLOWED_WITNESS_STATUSES: frozenset[str] = frozenset({"signed_git_tag", "unanchored_local", "invalid"})


def _attach_snapshot_witness_postures(
    repos: Sequence[Dict[str, Any]],
    witness_postures: Optional[Mapping[str, Mapping[str, Any]]],
) -> None:
    if witness_postures is None:
        return
    for row in repos:
        wp = witness_postures.get(str(row.get("repo_id") or ""))
        if not isinstance(wp, Mapping):
            continue
        raw_status = wp.get("status")
        status = raw_status if isinstance(raw_status, str) and raw_status in _ALLOWED_WITNESS_STATUSES else "invalid"
        row["witness_status"] = status
        row["anchor_signed"] = status == "signed_git_tag" and (wp.get("anchor_signed") is True)


def build_federated_snapshot_v1(
    digest: Mapping[str, Any],
    *,
    witness_postures: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> Dict[str, Any]:
    """Wrap a federated Press digest in a canonical, tamper-evident v1 snapshot envelope."""
    import copy

    repos, epics, skipped = _canonicalize_snapshot_lists(digest)
    _attach_snapshot_witness_postures(repos, witness_postures)
    headline = copy.deepcopy(dict(digest.get("headline_counts") or {}))
    raw_esc = digest.get("escalation_posture")
    esc = copy.deepcopy(dict(raw_esc)) if isinstance(raw_esc, Mapping) else {}
    policy_status = str(digest.get("policy_status") or "FAIL")
    budget_status = str(digest.get("budget_status") or "unconfigured")
    truncated = int(digest.get("truncated_epics") or 0)
    core = {
        "snapshot_schema": FEDERATED_SNAPSHOT_SCHEMA,
        "headline_counts": headline,
        "policy_status": policy_status,
        "budget_status": budget_status,
        "escalation_posture": esc,
        "mcp_rbac_deny": int(digest.get("mcp_rbac_deny") or 0),
        "repos": repos,
        "top_epics": epics,
        "truncated_epics": truncated,
        "skipped_repos": skipped,
    }
    counts = (
        int(esc.get("policy_lock_configured_count") or 0),
        len(repos),
        int(core["mcp_rbac_deny"]),
        len(epics),
        truncated + len(skipped),
    )
    return {
        "schema_version": digest.get("schema_version", SCHEMA_VERSION),
        "tier": digest.get("tier", "federated_front_page"),
        **core,
        "snapshot_digest": _compute_federated_snapshot_digest(core),
        "cowan_chunks": _build_federated_cowan_chunks(headline, policy_status, budget_status, str(esc.get("status") or "invalid"), counts),
        "markdown": str(digest.get("markdown") or ""),
    }


def _is_strict_budget_ok(entry: Mapping[str, Any]) -> bool:
    raw = entry.get("budget_status")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return True
    if not isinstance(raw, str):
        return False
    return raw.strip().lower() in ("unconfigured", "ok", "downgrade")


def _is_strict_escalation_ok(entry: Mapping[str, Any], *, key: str = "escalation_posture") -> bool:
    raw = entry.get(key)
    if raw is None:
        return True
    if key == "escalation_posture":
        if not isinstance(raw, Mapping):
            return False
        raw = raw.get("status")
        if raw is None:
            return False
    if not isinstance(raw, str):
        return False
    return raw.strip().lower() in ("locked", "default")


def _is_strict_repo_ok(repo: Any) -> bool:
    if not isinstance(repo, Mapping):
        return False
    if repo.get("witness_status") == "invalid":
        return False
    r_status = str(repo.get("policy_status") or "").upper()
    return (
        r_status in ("PASS", "WARN")
        and repo.get("audit_chain_ok") is True
        and _is_strict_budget_ok(repo)
        and _is_strict_escalation_ok(repo, key="escalation_status")
    )


def _validate_min_repos(min_repos: Optional[int]) -> None:
    if min_repos is not None and (isinstance(min_repos, bool) or not isinstance(min_repos, int) or min_repos < 1):
        raise ValueError("min_repos must be a positive integer")


def evaluate_federated_snapshot_exit_code(
    snapshot: Any,
    *,
    strict: bool = False,
    min_repos: Optional[int] = None,
) -> int:
    """Return 0 when relaxed/healthy, 1 on strict governance/skipped/min-repos failure, 2 on empty or invalid snapshot."""
    _validate_min_repos(min_repos)
    if not strict:
        return 0
    if not isinstance(snapshot, Mapping):
        return 2
    repos = snapshot.get("repos")
    headline = snapshot.get("headline_counts")
    if not isinstance(headline, Mapping) or not isinstance(repos, Sequence) or isinstance(repos, (str, bytes)) or not repos:
        return 2
    if min_repos is not None and len(repos) < min_repos:
        return 1
    skipped = snapshot.get("skipped_repos")
    if isinstance(skipped, Sequence) and not isinstance(skipped, (str, bytes)) and len(skipped) > 0:
        return 1
    return evaluate_federated_press_strict(snapshot, strict=True)


def evaluate_federated_press_strict(digest: Mapping[str, Any], *, strict: bool = False) -> int:
    """Return 0 when relaxed or healthy; exit 1 under strict mode on FAIL policy, halt/error budget, invalid escalation, or degraded audit."""
    if not strict:
        return 0
    if not isinstance(digest, Mapping):
        return 1
    headline = digest.get("headline_counts")
    repos = digest.get("repos")
    if not isinstance(headline, Mapping) or not isinstance(repos, Sequence) or isinstance(repos, (str, bytes)) or not repos:
        return 1
    p_status = str(digest.get("policy_status") or "").upper()
    if p_status not in ("PASS", "WARN") or headline.get("all_audit_chains_ok") is not True or not _is_strict_budget_ok(digest) or not _is_strict_escalation_ok(digest):
        return 1
    return 0 if all(_is_strict_repo_ok(repo) for repo in repos) else 1
