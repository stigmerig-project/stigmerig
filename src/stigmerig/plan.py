"""Zero-dependency markdown plan parser and rolling-wave phase advancement."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
from typing import TYPE_CHECKING, Any, Mapping, Optional, Sequence

if TYPE_CHECKING:
    import argparse


DEFAULT_VALID_ARCHETYPES: tuple[str, ...] = (
    "researcher",
    "diff_synthesizer",
    "unit_tester",
    "policy_gatekeeper",
    "prose_auditor",
    "wiki_indexer",
    "summarizer",
    "topology_reader",
    "stigmerig_coordinator",
)
TERMINAL_TASK_STATUSES: tuple[str, ...] = ("done", "cancelled", "canceled", "archived")
EXEMPT_PLAN_PREFIXES: tuple[str, ...] = ("spk-", "lrn-")
EXEMPT_PLAN_NAMES: frozenset[str] = frozenset({"readme.md", "index.md"})

_PHASE_HEADER_RE = re.compile(r"^(#{2,3})\s*Phase\s*0?([0-9a-zA-Z_-]+)(?::|\s|-|$)(.*)$", re.IGNORECASE | re.MULTILINE)
_ANY_TASK_RE = re.compile(r"^[*-]\s+\[([ xX])\]\s+(?:TSK-[0-9]+:\s*)?(.*?)(?:\s+\[(?:archetype:\s*)?([a-zA-Z0-9_]+)\])?$")
_UNCHECKED_TASK_RE = re.compile(r"^[*-]\s+\[\s\]\s+(?:TSK-[0-9]+:\s*)?(.*?)(?:\s+\[(?:archetype:\s*)?([a-zA-Z0-9_]+)\])?$")
_SUB_BULLET_RE = re.compile(r"^(?:\s{2,}|\t+)[*-]\s+(.*)$")
_PATH_EXTS = (".py", ".md", ".json", ".yaml", ".yml", ".sh", ".ps1", ".ts", ".tsx", ".js", ".css", ".html")


def _unwrap_symmetric_quotes(text: str) -> str:
    """Strip one balanced outer quote or backtick pair when absent inside."""
    s = text.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"', "`") and s[0] not in s[1:-1]:
        return s[1:-1].strip()
    return s


def _extract_spec_items(plan_text: str) -> list[str]:
    """Extract numbered specification items from level-2 specification sections."""
    section_re = re.compile(
        r"^##\s+[^\n]*(?:Specification|Technical Spec)[^\n]*(?:\r?\n|\Z)(.*?)(?=^## |\Z)",
        re.IGNORECASE | re.MULTILINE | re.DOTALL,
    )
    items: list[str] = []
    for match in section_re.finditer(plan_text):
        body = re.sub(r"(?m)^```.*\r?$", "", match.group(1))
        for part in re.split(r"(?m)^\s*\d+\.\s+", body)[1:]:
            cleaned = part.strip()
            if cleaned:
                items.append(cleaned)
    return items


def _spec_item_matches_files(item: str, cands: list[tuple[str, str]]) -> bool:
    non_empty = [ln for ln in item.splitlines() if ln.strip()]
    head = "\n".join(non_empty[:2]).replace("\\", "/")
    for norm, base in cands:
        if (norm in head) or (base not in {"README.md", "__init__.py"} and bool(base) and base in head):
            return True
    return False


def _truncate_spec_text(joined: str, max_chars: int) -> str:
    cut = joined.rfind("\n", 0, max_chars)
    prefix = joined[:cut] if cut > 0 else joined[:max_chars]
    omitted_headers = [
        ln.strip()[:80]
        for ln in joined[len(prefix):].splitlines()
        if ln.strip().startswith(("#", "**"))
    ][:5]
    anchor_hint = f"; omitted sections: {', '.join(omitted_headers)}" if omitted_headers else ""
    return f"{prefix}\n... [SPEC TRUNCATED at {max_chars:,} chars{anchor_hint}]"


def _hydrate_spec_context(
    spec_items: list[str],
    layer2_files: list[str],
    explicit_lines: list[str],
    max_chars: int = 4800,
) -> Optional[str]:
    """Hydrate task context from explicit lines and file-matched spec blocks."""
    cands = [(n, Path(n).name) for f in layer2_files or () if (n := f.strip().replace("\\", "/"))]
    matched = [item for item in spec_items if _spec_item_matches_files(item, cands)]
    combined = list(dict.fromkeys(p.strip() for p in [*explicit_lines, *matched] if p.strip()))
    if not combined:
        return None
    joined = "\n\n".join(combined)
    return joined if len(joined) <= max_chars else _truncate_spec_text(joined, max_chars)


def discover_plan_phases(plan_path: str | Path) -> list[dict[str, Any]]:
    """Scan a markdown plan and return phase metadata with completion counts."""
    content = Path(plan_path).read_text(encoding="utf-8")
    phases: list[dict[str, Any]] = []
    for match in _PHASE_HEADER_RE.finditer(content):
        level = len(match.group(1))
        phase_id = match.group(2).strip()
        suffix = match.group(3).strip().lstrip(":- ").strip()
        next_match = re.compile(rf"^#{{1,{level}}}\s", re.MULTILINE).search(content, match.end())
        block = content[match.end() : (next_match.start() if next_match else len(content))]
        total, done, unchecked = 0, 0, 0
        for line in block.splitlines():
            if tm := _ANY_TASK_RE.match(line.strip()):
                total += 1
                if tm.group(1).lower() == "x":
                    done += 1
                else:
                    unchecked += 1
        phases.append({
            "phase_id": phase_id,
            "title": f"Phase {phase_id}: {suffix}" if suffix else f"Phase {phase_id}",
            "total_tasks": total,
            "completed_tasks": done,
            "has_unchecked": unchecked > 0,
            "unchecked_count": unchecked,
        })
    return phases


def _find_phase_block(plan_path: Path, phase_id: str | int) -> str:
    """Read plan file and return the slice belonging to phase_id."""
    if not plan_path.exists():
        raise FileNotFoundError(f"Plan file not found: {plan_path}")
    content = plan_path.read_text(encoding="utf-8")
    clean = str(phase_id).lower().replace("phase", "").strip()
    m = re.compile(rf"^(#{{2,3}})\s*Phase\s*0?{re.escape(clean)}(?::|\s|-|$)", re.IGNORECASE | re.MULTILINE).search(content)
    if not m:
        raise ValueError(f"Phase '{phase_id}' not found in {plan_path}")
    level = len(m.group(1))
    m2 = re.compile(rf"^#{{1,{level}}}\s", re.MULTILINE).search(content, m.end())
    return content[m.end() : (m2.start() if m2 else len(content))]


def _extract_inline_tags(raw_title: str) -> tuple[str, list[str]]:
    """Strip inline `(tags: a, b)` suffix from task title and return extracted tags."""
    tags: list[str] = []

    def _collect(match: re.Match[str]) -> str:
        for tok in re.split(r"[,;\s]+", match.group(1).strip()):
            clean = tok.strip().strip("'\"`")
            if clean and clean not in tags:
                tags.append(clean)
        return ""

    cleaned = re.sub(r"\s*\(\s*tags?:\s*([^)]+)\)", _collect, raw_title, flags=re.IGNORECASE).strip()
    return cleaned, tags


def _parse_task_header(tm: re.Match[str], allowed: set[str]) -> dict[str, Any]:
    """Create a task definition dictionary from an unchecked checkbox match."""
    raw_title, inline_tags = _extract_inline_tags(tm.group(1).strip())
    arch = tm.group(2).strip() if tm.group(2) else None
    if arch is None:
        if m_arch := re.search(r"\s*\[(?:archetype:\s*)?([a-zA-Z0-9_]+)\]\s*$", raw_title):
            if m_arch.group(1) in allowed:
                arch = m_arch.group(1)
                raw_title = raw_title[:m_arch.start()].strip()
    if arch not in allowed:
        arch = None
    isolated = "[isolated]" in raw_title.lower()
    if isolated:
        raw_title = re.sub(r"\[isolated\]", "", raw_title, flags=re.IGNORECASE).strip()
    return {
        "title": raw_title,
        "archetype": arch,
        "priority": 100,
        "task_type": "task",
        "tags": inline_tags,
        "criteria": [],
        "layer2_files": [],
        "context_lines": [],
        "isolated": isolated,
    }


def _add_layer2_files(task: dict[str, Any], raw_text: str) -> None:
    """Append deduplicated file paths from a sub-bullet value."""
    raw = raw_text.strip()
    raw = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
    for part in re.split(r"[,;\s]+", raw):
        if (clean := part.strip().strip("'\"`")) and clean not in task["layer2_files"]:
            task["layer2_files"].append(clean)


def _add_subbullet_tags(task: dict[str, Any], raw_text: str) -> None:
    """Append unique normalized tags from a `tags:` sub-bullet line."""
    bucket = task.setdefault("tags", [])
    seen = {str(x).lower() for x in bucket}
    for tok in re.split(r"[,;\s]+", raw_text.strip()):
        clean = tok.strip().strip("'\"`")
        if clean and clean.lower() not in seen:
            seen.add(clean.lower())
            bucket.append(clean)


def _apply_subbullet(task: dict[str, Any], sub_text: str) -> None:
    """Populate task metadata from one indented markdown sub-bullet line."""
    if sub_text.lower() in ("isolated", "isolated: true", "[isolated]", "tier: b"):
        task["isolated"] = True
        return
    if m := re.match(r"^(?:context|spec|task_context):\s*(.*)$", sub_text, re.IGNORECASE):
        if val := _unwrap_symmetric_quotes(m.group(1)):
            task["context_lines"].append(val)
    elif m := re.match(r"^(?:files?|paths?|targets?|layer2(?:_files)?):\s*(.*)$", sub_text, re.IGNORECASE):
        _add_layer2_files(task, m.group(1))
    elif m := re.match(r"^(?:criteria|criterion|ac|acceptance(?:\s+criteria)?):\s*(.*)$", sub_text, re.IGNORECASE):
        if (val := _unwrap_symmetric_quotes(m.group(1))) and val not in task["criteria"]:
            task["criteria"].append(val)
    elif m := re.match(r"^tags?:\s*(.*)$", sub_text, re.IGNORECASE):
        _add_subbullet_tags(task, m.group(1))
    elif (sub_text.endswith(_PATH_EXTS) or sub_text.startswith(("factory/", "wiki/", "tests/", "docs/", "src/"))) and " " not in sub_text:
        _add_layer2_files(task, sub_text)
    elif sub_text not in task["criteria"]:
        task["criteria"].append(sub_text)


def parse_plan_phase(
    plan_path: str | Path,
    phase_id: str | int,
    valid_archetypes: Optional[Sequence[str]] = None,
) -> list[dict[str, Any]]:
    """Extract unchecked tasks and metadata from one markdown plan phase."""
    p = Path(plan_path)
    block = _find_phase_block(p, phase_id)
    spec_items = _extract_spec_items(p.read_text(encoding="utf-8"))
    allowed = set(valid_archetypes or DEFAULT_VALID_ARCHETYPES)
    tasks: list[dict[str, Any]] = []
    cur: Optional[dict[str, Any]] = None
    for line in block.splitlines():
        if tm := _UNCHECKED_TASK_RE.match(line.strip()):
            cur = _parse_task_header(tm, allowed)
            tasks.append(cur)
        elif cur is not None and (sm := _SUB_BULLET_RE.match(line)):
            _apply_subbullet(cur, sm.group(1).strip())
        elif line.strip() and not line.startswith((" ", "\t")):
            cur = None
    for task in tasks:
        task["criteria"] = task["criteria"] or None
        task["layer2_files"] = task["layer2_files"] or None
        if hydrated := _hydrate_spec_context(spec_items, task["layer2_files"] or [], task.pop("context_lines", [])):
            task["task_context"] = hydrated
    return tasks


def is_doc_lock_task(task: Mapping[str, Any]) -> bool:
    """Return True if a task represents an epic doc-lock closing task."""
    tags = {t.strip().lower() for t in str(task.get("tags") or "").split(",") if t.strip()}
    if "doc-lock" in tags:
        return True
    title = str(task.get("title") or "").lower()
    return "doc-lock" in title or "doc lock" in title


def partition_epic_children(
    children: Sequence[Mapping[str, Any]],
    terminal_statuses: Sequence[str] = TERMINAL_TASK_STATUSES,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split non-terminal epic child tasks into blocking tasks and open doc-lock tasks."""
    done_set = {s.lower() for s in terminal_statuses}
    blocking: list[dict[str, Any]] = []
    open_doc_lock: list[dict[str, Any]] = []
    for child in children:
        status = str(child.get("status") or "").strip().lower()
        if status in done_set:
            continue
        item = dict(child)
        if is_doc_lock_task(item):
            open_doc_lock.append(item)
        else:
            blocking.append(item)
    return blocking, open_doc_lock


def compute_wave_capacity(open_doc_lock_count: int, max_wave_tasks: int = 5) -> int:
    """Return available wave slots preserving the hard total active-child ceiling."""
    return max(0, int(max_wave_tasks) - max(0, int(open_doc_lock_count)))


def _next_sequential_task_ids(rig: Any, count: int) -> list[str]:
    """Allocate next sequential TSK-NNN identifiers from existing rig tasks."""
    max_num = 0
    for row in rig.list_tasks():
        if m := re.fullmatch(r"TSK-(\d+)", str(row.get("id") or ""), re.IGNORECASE):
            max_num = max(max_num, int(m.group(1)))
    return [f"TSK-{max_num + i:03d}" for i in range(1, count + 1)]


def _pick_target_phase(phases: list[dict[str, Any]], phase_override: Optional[str]) -> Optional[str]:
    """Return explicit phase override or the first phase with unchecked tasks."""
    if phase_override:
        return phase_override
    return next((p["phase_id"] for p in phases if p["has_unchecked"]), None)


def _merge_seeded_tags(epic_tags: Optional[str], task_tags: Sequence[str]) -> Optional[str]:
    """Inherit non-epic tags from parent epic and merge per-task tags."""
    merged: list[str] = []
    seen: set[str] = set()
    raw_parts = [t.strip() for t in str(epic_tags or "").split(",") if t.strip()]
    for tok in (*raw_parts, *(str(t).strip() for t in task_tags if str(t).strip())):
        low = tok.lower()
        if low == "epic" or low in seen:
            continue
        seen.add(low)
        merged.append(tok)
    return ",".join(merged) or None


def advance_plan_phase(
    rig: Any,
    epic_id: str,
    plan_path: str | Path,
    phase_override: Optional[str] = None,
    dry_run: bool = False,
    author: str = "stigmerig",
) -> dict[str, Any]:
    """Advance a standalone StigmeRig epic to the next phase respecting doc-lock capacity."""
    epic = rig.get_task(epic_id)
    if not epic:
        return {"ok": False, "error": f"Epic '{epic_id}' not found"}
    blocking, open_doc_lock = partition_epic_children(rig.list_tasks(parent_id=epic_id))
    if blocking:
        return {"ok": False, "error": "ACTIVE_TASKS_REMAIN", "active_tasks": [t["id"] for t in blocking]}

    phases = discover_plan_phases(plan_path)
    if not phases:
        return {"ok": False, "error": f"No phase headers found in plan {plan_path}"}
    target_phase = _pick_target_phase(phases, phase_override)
    if not target_phase:
        if open_doc_lock:
            return {
                "ok": False,
                "error": "ACTIVE_TASKS_REMAIN",
                "message": "Open doc-lock child tasks must close before final completion.",
                "active_tasks": [t["id"] for t in open_doc_lock],
            }
        return {"ok": True, "all_phases_complete": True, "epic_id": epic_id}

    extracted = parse_plan_phase(plan_path, target_phase)
    cap = compute_wave_capacity(len(open_doc_lock), 5)
    if not extracted or len(extracted) > cap:
        err = "ROLLING_WAVE_CAP_EXCEEDED" if len(extracted) > cap else f"No unchecked tasks in Phase '{target_phase}'"
        return {"ok": False, "error": err, "available_capacity": cap, "requested": len(extracted)}
    if dry_run:
        return {"ok": True, "dry_run": True, "epic_id": epic_id, "phase": target_phase, "available_capacity": cap, "tasks_to_seed": extracted}

    if hasattr(rig, "seed_epic_wave"):
        res = rig.seed_epic_wave(epic_id=epic_id, specs=extracted, author=author, max_wave_tasks=5)
        if not res.get("ok"):
            return res
        return {"ok": True, "epic_id": epic_id, "phase": target_phase, "seeded_count": res["seeded_count"], "tasks": res["tasks"]}

    new_ids = _next_sequential_task_ids(rig, len(extracted))
    seeded = [
        rig.create_task(
            task_id=tid,
            title=spec["title"],
            parent_id=epic_id,
            tags=_merge_seeded_tags(epic.get("tags"), spec.get("tags") or ()),
            author=author,
            archetype=spec.get("archetype") or "diff_synthesizer",
            priority=spec.get("priority", 100),
        )
        for tid, spec in zip(new_ids, extracted)
    ]
    return {"ok": True, "epic_id": epic_id, "phase": target_phase, "seeded_count": len(seeded), "tasks": seeded}


def is_active_wip_plan(filename: str) -> bool:
    """Return True if a top-level file in plans_dir counts toward active plan WIP."""
    lower = filename.strip().lower()
    if not lower.endswith(".md"):
        return False
    if lower in EXEMPT_PLAN_NAMES:
        return False
    if any(lower.startswith(prefix) for prefix in EXEMPT_PLAN_PREFIXES):
        return False
    return True


def list_active_wip_plans(plans_dir: Path) -> list[str]:
    """Return sorted active non-spike plan filenames directly inside plans_dir."""
    if not plans_dir.is_dir():
        return []
    try:
        return sorted(
            entry.name
            for entry in plans_dir.iterdir()
            if entry.is_file() and is_active_wip_plan(entry.name)
        )
    except OSError:
        return []


def check_active_plans_wip(
    rig_dir: Optional[Path | str] = None,
    *,
    plans_dir: Optional[Path | str] = None,
    max_active_plans: Optional[int] = None,
) -> dict[str, Any]:
    """Evaluate active non-spike plans in plans_dir against opt-in rig.json max_active_plans."""
    from stigmerig.traps_config import load_rig_config, resolve_rig_dir

    resolved_rig = resolve_rig_dir(rig_dir)
    cfg = load_rig_config(resolved_rig)
    if plans_dir is not None:
        resolved_plans = Path(plans_dir)
        if not resolved_plans.is_absolute():
            resolved_plans = resolved_rig.parent / resolved_plans
    else:
        cfg_plans = Path(str(cfg.get("plans_dir") or "docs/plans"))
        resolved_plans = cfg_plans if cfg_plans.is_absolute() else (resolved_rig.parent / cfg_plans)

    eff_cap = max_active_plans if max_active_plans is not None else cfg.get("max_active_plans")
    if eff_cap is not None and (isinstance(eff_cap, bool) or not isinstance(eff_cap, int) or eff_cap < 1):
        raise ValueError(f"max_active_plans must be a positive integer (>= 1), got {eff_cap!r}")

    active = list_active_wip_plans(resolved_plans)
    if eff_cap is None:
        return {
            "ok": True,
            "active_plans": active,
            "active_count": len(active),
            "max_active_plans": None,
            "plans_dir": str(resolved_plans),
            "message": f"Active plan WIP cap disabled ({len(active)} active plan(s)).",
        }
    ok = len(active) <= eff_cap
    if ok:
        suffix = f": {', '.join(active)}" if active else "."
        msg = f"Active plan WIP within cap ({len(active)}/{eff_cap}){suffix}"
    else:
        msg = (
            f"Active plan WIP cap exceeded ({len(active)}/{eff_cap}): {', '.join(active)}. "
            "Move finished plans to completed/ or deferred/, or use SPK-*.md for short spikes."
        )
    return {
        "ok": ok,
        "active_plans": active,
        "active_count": len(active),
        "max_active_plans": eff_cap,
        "plans_dir": str(resolved_plans),
        "message": msg,
    }


def add_plan_parser(subparsers: Any) -> argparse.ArgumentParser:
    """Register `stigmerig plan phases|advance|wip` CLI subcommands."""
    p_plan = subparsers.add_parser("plan", help="Parse markdown plans, check WIP caps, and advance rolling waves")
    plan_sub = p_plan.add_subparsers(dest="subcommand", required=True)
    p_ph = plan_sub.add_parser("phases", help="Inspect phases and completion counts in a plan")
    p_ph.add_argument("--plan", required=True, help="Path to markdown plan file")
    p_ph.add_argument("--json", action="store_true", help="Emit JSON phase summary")

    p_adv = plan_sub.add_parser("advance", help="Seed next unseeded plan phase for a standalone epic")
    p_adv.add_argument("--epic", required=True, help="Parent epic task ID")
    p_adv.add_argument("--plan", required=True, help="Path to markdown plan file")
    p_adv.add_argument("--phase", default=None, help="Explicit phase ID override")
    p_adv.add_argument("--author", default="stigmerig", help="Author attribution for created tasks")
    p_adv.add_argument("--dry-run", action="store_true", help="Preview phase seeding without writing queue.db")
    p_adv.add_argument("--json", action="store_true", help="Emit JSON output")

    p_wip = plan_sub.add_parser("wip", help="Check active non-spike plans against rig.json max_active_plans")
    p_wip.add_argument("--plans-dir", default=None, help="Override plans directory path")
    p_wip.add_argument("--max-active", type=int, default=None, help="Override max_active_plans cap (>= 1)")
    p_wip.add_argument("--json", action="store_true", help="Emit JSON WIP status")
    return p_plan


def run_plan_command(args: argparse.Namespace, rig: Optional[Any] = None) -> int:
    """Execute `stigmerig plan phases|advance|wip` CLI command."""
    as_json = bool(getattr(args, "json", False))
    sub = getattr(args, "subcommand", "")
    if sub == "phases":
        phases = discover_plan_phases(args.plan)
        if as_json:
            print(json.dumps({"ok": True, "plan": str(args.plan), "phases": phases}, indent=2))
        else:
            for p in phases:
                print(f"{p['title']}: {p['completed_tasks']}/{p['total_tasks']} done")
        return 0
    if sub == "wip":
        res = check_active_plans_wip(
            rig_dir=getattr(args, "rig_dir", None),
            plans_dir=getattr(args, "plans_dir", None),
            max_active_plans=getattr(args, "max_active", None),
        )
        if as_json:
            print(json.dumps(res, indent=2))
        else:
            prefix = "[PASS]" if res["ok"] else "[FAIL]"
            print(f"{prefix} {res['message']}")
        return 0 if res["ok"] else 1
    if rig is None:
        print("[ERROR] StigmeRigDB instance required for plan advance", file=sys.stderr)
        return 1
    res = advance_plan_phase(
        rig=rig,
        epic_id=args.epic,
        plan_path=args.plan,
        phase_override=getattr(args, "phase", None),
        dry_run=bool(getattr(args, "dry_run", False)),
        author=getattr(args, "author", "stigmerig"),
    )
    dirty_fn = getattr(rig, "detect_dirty_locked_tests", None)
    if callable(dirty_fn) and (dirty_tests := dirty_fn()):
        res.setdefault("warnings", []).append(
            f"Dirty locked test file(s) may block task review under enforce_test_lock: {', '.join(dirty_tests)}"
        )
    print(json.dumps(res, indent=2) if as_json else str(res))
    return 0 if res.get("ok") else 1
