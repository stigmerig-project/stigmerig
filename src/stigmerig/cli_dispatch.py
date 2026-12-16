"""Lazy subcommand parser builder and stateful CLI dispatcher for StigmeRig.

Must NEVER import `stigmerig.cli` at module level to keep topology acyclic.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, Mapping, Optional, Sequence

if TYPE_CHECKING:
    import argparse

_GIT_ENV_STRIP = frozenset({
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
})
_GIT_EXCLUDE_PATHSPECS = (
    ":(exclude).stigmerig",
    ":(exclude).stigmerig/**",
    ":(exclude).worktrees",
    ":(exclude).worktrees/**",
    ":(exclude)*.db-wal",
    ":(exclude)*.db-shm",
)


def _git_output_lines(ws_root: Path, clean_env: dict[str, str], *git_args: str) -> Optional[list[str]]:
    import subprocess

    try:
        proc = subprocess.run(
            ["git", *git_args], cwd=str(ws_root), env=clean_env,
            capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout.splitlines() if proc.returncode == 0 else None


def detect_git_touched_paths(rig_dir: Path, task_id: str) -> list[str]:
    """Detect modified, untracked, or task-branch paths inside a git-backed workspace."""
    ws_root = rig_dir.parent.resolve()
    if not (ws_root / ".git").exists():
        return []
    clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
    detected: list[str] = []

    def _collect(lines: Optional[list[str]]) -> None:
        for raw in lines or ():
            norm = raw.strip().replace("\\", "/").lstrip("/")
            if not norm or norm in (".stigmerig", ".worktrees") or norm.startswith((".stigmerig/", ".worktrees/")) or norm.endswith((".db-wal", ".db-shm")):
                continue
            detected.append(norm)

    if _git_output_lines(ws_root, clean_env, "rev-parse", "--verify", "--quiet", "HEAD") is not None:
        _collect(_git_output_lines(ws_root, clean_env, "diff", "--name-only", "HEAD", "--", ".", *_GIT_EXCLUDE_PATHSPECS))
    else:
        _collect(_git_output_lines(ws_root, clean_env, "diff", "--cached", "--name-only", "--", ".", *_GIT_EXCLUDE_PATHSPECS))
        _collect(_git_output_lines(ws_root, clean_env, "diff", "--name-only", "--", ".", *_GIT_EXCLUDE_PATHSPECS))
    _collect(_git_output_lines(ws_root, clean_env, "ls-files", "--others", "--exclude-standard", "--", ".", *_GIT_EXCLUDE_PATHSPECS))
    branch_lines = _git_output_lines(ws_root, clean_env, "symbolic-ref", "--quiet", "--short", "HEAD")
    if branch_lines and branch_lines[0].strip() == f"task/{task_id}":
        if _git_output_lines(ws_root, clean_env, "show-ref", "--verify", "--quiet", "refs/heads/main") is not None:
            _collect(_git_output_lines(ws_root, clean_env, "diff", "--name-only", "refs/heads/main...HEAD", "--", ".", *_GIT_EXCLUDE_PATHSPECS))
    return list(dict.fromkeys(detected))


def _parse_numstat_totals(numstat_lines: Optional[list[str]]) -> tuple[int, int]:
    added, deleted = 0, 0
    for raw in numstat_lines or ():
        parts = raw.split("\t", 2)
        if len(parts) < 2 or parts[0].strip() == "-" or parts[1].strip() == "-":
            continue
        try:
            added += int(parts[0].strip())
            deleted += int(parts[1].strip())
        except ValueError:
            continue
    return added, deleted


def detect_git_diff_metrics(rig_dir: Path, task_id: str) -> Optional[dict[str, int]]:
    """Compute diff metrics automatically from git numstat when `--diffstat` is omitted."""
    ws_root = rig_dir.parent.resolve()
    if not (ws_root / ".git").exists():
        return None
    clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
    diff_target: Optional[str] = None
    branch_lines = _git_output_lines(ws_root, clean_env, "symbolic-ref", "--quiet", "--short", "HEAD")
    if branch_lines and branch_lines[0].strip() == f"task/{task_id}" and _git_output_lines(ws_root, clean_env, "show-ref", "--verify", "--quiet", "refs/heads/main") is not None:
        diff_target = "refs/heads/main"
    elif _git_output_lines(ws_root, clean_env, "rev-parse", "--verify", "--quiet", "HEAD") is not None:
        diff_target = "HEAD"
    base_args = [diff_target] if diff_target is not None else ["--cached"]
    added, deleted = _parse_numstat_totals(_git_output_lines(ws_root, clean_env, "diff", "--numstat", *base_args, "--", ".", *_GIT_EXCLUDE_PATHSPECS))
    del_lines = _git_output_lines(ws_root, clean_env, "diff", "--diff-filter=D", "--name-only", *base_args, "--", ".", *_GIT_EXCLUDE_PATHSPECS)
    files_deleted = sum(1 for ln in (del_lines or ()) if ln.strip())
    if added == 0 and deleted == 0 and files_deleted == 0:
        return None
    return {"lines_added": added, "lines_deleted": deleted, "net_loc_delta": added - deleted, "files_deleted": files_deleted}

FAST_STATELESS_COMMANDS: frozenset[str] = frozenset({
    "guide",
    "gate",
    "traps",
    "health",
    "secrets",
    "checkpoint",
    "install",
    "mcp",
    "ui",
})


def register_extra_subcommands(subparsers: Any) -> None:
    """Extension hook for Phase 2+ subcommands registered lazily."""
    from stigmerig.gate import add_gate_parser

    add_gate_parser(subparsers)


def extract_fast_command(raw_argv: Sequence[str]) -> Optional[str]:
    """Return top-level stateless command token if fast single-parser path applies."""
    if not raw_argv or any(tok in ("-h", "--help") for tok in raw_argv):
        return None
    tokens: list[str] = []
    skip_next = False
    for tok in raw_argv:
        if skip_next:
            skip_next = False
            continue
        if tok == "--rig-dir":
            skip_next = True
            continue
        if tok.startswith("--rig-dir="):
            continue
        if tok == "--":
            break
        tokens.append(tok)
    if not tokens:
        return None
    cmd = tokens[0]
    if cmd in FAST_STATELESS_COMMANDS:
        return cmd
    if cmd == "plan" and len(tokens) >= 2 and tokens[1] in ("phases", "wip"):
        return "plan"
    return None


def _parse_rig_dir_prefix(raw_argv: Sequence[str]) -> Optional[tuple[Optional[str], list[str]]]:
    """Extract optional --rig-dir and remaining positional/flag tokens, or None if -h/--help."""
    if not raw_argv or any(tok in ("-h", "--help") for tok in raw_argv):
        return None
    rig_dir: Optional[str] = None
    rest: list[str] = []
    i = 0
    while i < len(raw_argv):
        tok = raw_argv[i]
        if tok == "--rig-dir":
            if i + 1 >= len(raw_argv):
                return None
            rig_dir = raw_argv[i + 1]
            i += 2
            continue
        if tok.startswith("--rig-dir="):
            rig_dir = tok.split("=", 1)[1]
            i += 1
            continue
        rest.append(tok)
        i += 1
    return rig_dir, rest


def try_fast_stateless_argv(raw_argv: Sequence[str]) -> Optional[SimpleNamespace]:
    """Parse common guide and traps scan invocations without importing argparse."""
    parsed = _parse_rig_dir_prefix(raw_argv)
    if parsed is None:
        return None
    rig_dir, rest = parsed
    if not rest:
        return None
    if rest[0] == "guide":
        return _fast_parse_guide(rig_dir, rest[1:])
    if rest[0] == "gate":
        return _fast_parse_gate(rig_dir, rest[1:])
    if rest[0] == "ui":
        return _fast_parse_ui(rig_dir, rest[1:])
    if len(rest) >= 2 and rest[0] == "traps" and rest[1] == "scan":
        return _fast_parse_traps_scan(rig_dir, rest[2:])
    return None


def _fast_parse_gate(rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    changed, staged, full, as_json, as_compact = False, False, False, False, False
    task: Optional[str] = None
    i = 0
    while i < len(tail):
        tok = tail[i]
        if tok == "--changed":
            changed = True
            i += 1
        elif tok == "--staged":
            staged = True
            i += 1
        elif tok == "--full":
            full = True
            i += 1
        elif tok == "--json":
            as_json = True
            i += 1
        elif tok == "--compact":
            as_compact = True
            i += 1
        elif tok == "--task" and i + 1 < len(tail) and not tail[i + 1].startswith("-"):
            task = tail[i + 1]
            i += 2
        else:
            return None
    if (changed + staged + full) > 1:
        return None
    return SimpleNamespace(rig_dir=rig_dir, command="gate", changed=changed, staged=staged, full=full, task=task, json=as_json, compact=as_compact)


def _fast_parse_guide(rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    tier = "L1"
    topic: Optional[str] = None
    as_json = False
    i = 0
    while i < len(tail):
        tok = tail[i]
        if tok == "--json":
            as_json = True
            i += 1
        elif tok == "--tier" and i + 1 < len(tail) and tail[i + 1] == "L1":
            tier = "L1"
            i += 2
        elif tok == "--topic" and i + 1 < len(tail) and not tail[i + 1].startswith("-"):
            topic = tail[i + 1]
            i += 2
        else:
            return None
    return SimpleNamespace(rig_dir=rig_dir, command="guide", tier=tier, topic=topic, json=as_json)


def _fast_parse_ui(rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    """Parse common `stigmerig ui` ensure/hook invocations without importing argparse."""
    opts: dict[str, Any] = {
        "ensure": False, "hook": False, "quiet": False, "json": False,
        "auto_port": False, "allow_sentinel": False, "open": False, "app_window": False,
        "port": None, "ui_action": None, "rig_dir": rig_dir,
    }
    flag_map = {
        "--ensure": "ensure", "--hook": "hook", "--quiet": "quiet", "--json": "json",
        "--auto-port": "auto_port", "--allow-sentinel": "allow_sentinel",
        "--open": "open", "--app-window": "app_window",
    }
    i = 0
    while i < len(tail):
        tok = tail[i]
        if tok in flag_map:
            opts[flag_map[tok]] = True
            i += 1
        elif tok == "--port" and i + 1 < len(tail) and tail[i + 1].isdigit():
            opts["port"] = int(tail[i + 1])
            i += 2
        elif tok == "--rig-dir" and i + 1 < len(tail):
            opts["rig_dir"] = tail[i + 1]
            i += 2
        else:
            return None
    return SimpleNamespace(command="ui", **opts)


def _fast_parse_traps_scan(rig_dir: Optional[str], tail: Sequence[str]) -> Optional[SimpleNamespace]:
    as_json = False
    staged = False
    full = False
    include_candidates = False
    paths: list[str] = []
    for tok in tail:
        if tok == "--json":
            as_json = True
        elif tok == "--staged":
            staged = True
        elif tok == "--full":
            full = True
        elif tok == "--include-candidates":
            include_candidates = True
        elif tok.startswith("-"):
            return None
        else:
            paths.append(tok)
    return SimpleNamespace(
        rig_dir=rig_dir,
        command="traps",
        subcommand="scan",
        paths=paths or None,
        registry=None,
        include_candidates=include_candidates,
        json=as_json,
        write_baseline=None,
        baseline=None,
        staged=staged,
        full=full,
    )


def build_single_stateless_parser(cmd: str) -> Any:
    """Construct a minimal ArgumentParser loading only the requested stateless subcommand."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="stigmerig",
        description="Sovereign local-first multi-agent stigmergy coordination engine",
    )
    parser.add_argument("--rig-dir", type=str, default=None)
    subparsers = parser.add_subparsers(dest="command", required=True)
    if cmd == "guide":
        from stigmerig.guide import add_guide_parser

        add_guide_parser(subparsers)
    elif cmd == "plan":
        from stigmerig.plan import add_plan_parser

        add_plan_parser(subparsers)
    elif cmd == "traps":
        from stigmerig.traps_cli import add_traps_parser

        add_traps_parser(subparsers)
    elif cmd == "health":
        from stigmerig.health import add_health_parser

        add_health_parser(subparsers)
    elif cmd == "secrets":
        from stigmerig.leaks import add_secrets_parser

        add_secrets_parser(subparsers)
    elif cmd == "checkpoint":
        from stigmerig.gitops import add_gitops_parsers

        wt_sub = subparsers.add_parser("worktree").add_subparsers(dest="subcommand", required=True)
        add_gitops_parsers(subparsers, wt_sub)
    elif cmd == "install":
        from stigmerig.skills_installer import add_install_parser

        add_install_parser(subparsers)
    elif cmd == "mcp":
        p_mcp = subparsers.add_parser("mcp", help="Run native stdio MCP server")
        p_mcp.add_argument("--root", default=".")
        p_mcp.add_argument("--allow-rig", action="append", default=None)
        p_mcp.add_argument("--timeout", type=int, default=30)
    elif cmd == "gate":
        from stigmerig.gate import add_gate_parser

        add_gate_parser(subparsers)
    elif cmd == "ui":
        from stigmerig.ui_lifecycle import add_ui_parser

        add_ui_parser(subparsers)
    return parser


def _claim_failure_reason(rig: Any, task_id: str, agent: str) -> str:
    import datetime

    if not (task := rig.get_task(task_id)):
        return "task not found"
    if (status := task.get("status")) not in ("todo", "working"):
        return f"non-claimable status '{status}'"
    holder, lease_until = task.get("claimed_by"), task.get("lease_until")
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if holder and holder != agent and lease_until and lease_until >= now_iso:
        return f"active lease held by '{holder}' until {lease_until}"
    return "CAS version conflict"


def _run_task_create_or_read(args: argparse.Namespace, rig: Any) -> int:
    if args.subcommand == "create":
        task = rig.create_task(
            task_id=args.id,
            title=args.title,
            parent_id=args.parent,
            tags=args.tags,
            author=args.author,
            archetype=args.archetype,
            priority=args.priority,
        )
        print(json.dumps(task, indent=2))
        return 0
    if args.subcommand == "list":
        compact_json = bool(getattr(args, "compact", False))
        as_json = bool(getattr(args, "json", False))
        if compact_json and not as_json:
            raise ValueError("--compact requires --json")
        active_only = args.status is None and not getattr(args, "include_all", False)
        tasks = rig.list_tasks(status=args.status, parent_id=args.parent, active_only=active_only)
        if getattr(args, "card", False):
            cards = [format_cli_review_card(build_cli_review_card(rig, str(t["id"]))) for t in tasks[:35]]
            print("\n\n".join(cards) if cards else "No tasks found.")
            return 0
        if getattr(args, "raw", False) or as_json:
            print(json.dumps(tasks, separators=(",", ":")) if compact_json else json.dumps(tasks, indent=2))
            return 0
        compact = [
            {
                "id": t["id"],
                "status": t["status"],
                "priority": t.get("priority"),
                "title": str(t.get("title") or "")[:72],
                "parent_id": t.get("parent_id"),
                "claimed_by": t.get("claimed_by"),
            }
            for t in tasks[:35]
        ]
        print("[\n  " + ",\n  ".join(json.dumps(row) for row in compact) + "\n]" if compact else "[]")
        return 0
    task = rig.get_task(args.id)
    if not task:
        print(f"[ERROR] Task {args.id} not found", file=sys.stderr)
        return 1
    out = dict(task)
    if rubric := rig.get_high_friction_rubric(task):
        out["high_friction_rubric"] = list(rubric)
    print(json.dumps(out, indent=2))
    return 0


def _claim_next_task(args: argparse.Namespace, rig: Any) -> int:
    """Atomically claim the highest-priority unblocked todo task under backpressure rules."""
    from stigmerig.db_helpers import load_rig_config, select_next_claimable_task

    max_rev = load_rig_config(rig.rig_dir).get("max_pending_review")
    reason = "No claimable todo tasks available"
    for _ in range(3):
        all_tasks = rig.list_tasks(status=None, parent_id=None, active_only=False)
        cand, reason = select_next_claimable_task(
            all_tasks,
            max_pending_review=max_rev,
            force_backpressure=args.force_backpressure,
            parent_id=getattr(args, "parent", None),
        )
        if cand is None:
            if getattr(args, "json", False):
                print(json.dumps({"ok": True, "claimed": False, "task_id": None, "reason": reason}, indent=2))
            else:
                print(reason)
            return 0
        tid = str(cand["id"])
        if rig.claim_task(task_id=tid, agent=args.agent, ttl_seconds=args.ttl, ignore_backpressure=args.force_backpressure):
            return _emit_claim_success(args, rig, tid, include_claimed=True)
    print(f"[ERROR] Failed to claim next task: {reason}", file=sys.stderr)
    return 1


def _extract_review_card_context(
    rig: Any, task_id: str
) -> tuple[str, Optional[Mapping[str, Any]], bool, bool, list[str]]:
    """Load latest review_submitted fields for CLI decision card rendering."""
    if not hasattr(rig, "get_queue_conn"):
        return "", None, False, False, []
    with rig.get_queue_conn() as conn:
        row = conn.execute(
            "SELECT payload FROM task_events WHERE task_id = ? AND event_type = 'review_submitted' ORDER BY id DESC LIMIT 1",
            (task_id,),
        ).fetchone()
    if not row or not row["payload"]:
        return "", None, False, False, []
    try:
        parsed = json.loads(row["payload"])
    except json.JSONDecodeError:
        return "", None, False, False, []
    if not isinstance(parsed, dict):
        return "", None, False, False, []
    return (
        str(parsed.get("summary") or "").strip(),
        parsed.get("diff_metrics") if isinstance(parsed.get("diff_metrics"), dict) else None,
        bool(parsed.get("evidence")),
        bool(str(parsed.get("verification_cmd") or "").strip()),
        [str(p) for p in (parsed.get("touched_paths") or ()) if p],
    )


def _collect_review_risk_tags(
    rig: Any, cfg: Mapping[str, Any], task: Mapping[str, Any], touched: Sequence[str]
) -> list[str]:
    """Collect configured high-friction tags and path markers for a CLI review card."""
    hf_tags = {str(t).strip().lower() for t in (cfg.get("high_friction_tags") or ())}
    risk_tags = [t.strip() for t in str(task.get("tags") or "").split(",") if t.strip().lower() in hf_tags]
    if not risk_tags and touched and hasattr(rig, "get_high_friction_rubric") and rig.get_high_friction_rubric(task, touched):
        risk_tags.append("high-friction-path")
    return risk_tags


def build_cli_review_card(
    rig: Any,
    task_id: str,
    *,
    summary: str = "",
    diff_metrics: Optional[Mapping[str, Any]] = None,
    has_evidence: bool = False,
    has_verification: bool = False,
) -> dict[str, Any]:
    """Assemble compact 4-chunk decision card dictionary for CLI output."""
    from stigmerig.db_helpers import load_rig_config

    cfg = load_rig_config(rig.rig_dir)
    task = (rig.get_task(task_id) or {}) if hasattr(rig, "get_task") else {}
    ev_sum, ev_dm, ev_has_ev, ev_has_ver, touched = _extract_review_card_context(rig, task_id)
    final_sum = (summary or ev_sum or str(task.get("title") or task_id)).strip()
    dm = diff_metrics if diff_metrics is not None else ev_dm
    pending = len(rig.list_tasks(status="review", active_only=False))
    max_rev = cfg.get("max_pending_review")
    return {
        "task_id": task_id,
        "summary": final_sum,
        "gates": {"verification": bool(has_verification or ev_has_ver), "evidence": bool(has_evidence or ev_has_ev)},
        "net_loc": dm.get("net_loc_delta") if isinstance(dm, Mapping) else None,
        "risk_tags": _collect_review_risk_tags(rig, cfg, task, touched),
        "review_queue": f"{pending}/{max_rev}" if max_rev else str(pending),
    }


def format_cli_review_card(card: Mapping[str, Any]) -> str:
    """Format a CLI review decision card as 4 concise lines."""
    gates = card.get("gates") or {}
    v_str = "PASS" if gates.get("verification") else "MISS"
    e_str = "PASS" if gates.get("evidence") else "MISS"
    net_loc = card.get("net_loc")
    diff_str = str(net_loc) if net_loc is not None else "n/a"
    risks = ", ".join(str(r) for r in (card.get("risk_tags") or ())) or "none"
    return "\n".join([
        f"[{card.get('task_id')}] {card.get('summary') or ''}",
        f"  gates: verify={v_str} evidence={e_str} | queue={card.get('review_queue', '0')}",
        f"  diff: net_loc={diff_str}",
        f"  risk: {risks}",
    ])


def _emit_claim_success(args: argparse.Namespace, rig: Any, tid: str, *, include_claimed: bool = False) -> int:
    dirty_fn = getattr(rig, "detect_dirty_locked_tests", None)
    dirty_tests = dirty_fn() if callable(dirty_fn) else []
    warn_msg = (
        f"Dirty locked test file(s) may block task review under enforce_test_lock: {', '.join(dirty_tests)}"
        if dirty_tests
        else ""
    )
    if getattr(args, "json", False):
        claimed = rig.get_task(tid) or {}
        payload: dict[str, object] = {"ok": True, "task_id": tid, "claimed_by": args.agent}
        if include_claimed:
            payload["claimed"] = True
        if rubric := rig.get_high_friction_rubric(claimed):
            payload["high_friction_rubric"] = list(rubric)
        if warn_msg:
            payload["warnings"] = [warn_msg]
        print(json.dumps(payload, indent=2))
    else:
        print(f"Task {tid} claimed by {args.agent}")
        if warn_msg:
            print(f"[WARN] {warn_msg}", file=sys.stderr)
    return 0


def _run_task_claim_or_fail(args: argparse.Namespace, rig: Any) -> int:
    if args.subcommand == "claim":
        use_next = bool(getattr(args, "next", False))
        if use_next and args.id is not None:
            raise ValueError("Cannot combine --id with --next")
        if not use_next and args.id is None:
            raise ValueError("Specify --id <ID> or --next")
        if use_next:
            return _claim_next_task(args, rig)
        ok = rig.claim_task(
            task_id=args.id,
            agent=args.agent,
            ttl_seconds=args.ttl,
            ignore_backpressure=args.force_backpressure,
        )
        if not ok:
            print(f"[ERROR] Failed to claim task {args.id}: {_claim_failure_reason(rig, args.id, args.agent)}", file=sys.stderr)
            return 1
        return _emit_claim_success(args, rig, args.id)
    ok = rig.fail_task(task_id=args.id, agent=args.agent, reason=args.reason)
    if not ok:
        print(f"[ERROR] Failed to mark task {args.id} blocked", file=sys.stderr)
        return 1
    if friction_notes := getattr(args, "friction_notes", None):
        rig.record_friction(args.id, args.agent, "fail", friction_notes)
    print(f"Task {args.id} marked blocked: {args.reason}")
    return 0


def _run_task_done(args: argparse.Namespace, rig: Any, helpers: Mapping[str, Any]) -> int:
    from stigmerig.db import parse_diffstat_metrics

    fu_ids: list[str] = []
    done_metrics = (
        parse_diffstat_metrics(args.diffstat)
        if getattr(args, "diffstat", None)
        else helpers["detect_diff_metrics"](rig.rig_dir, args.id)
    )
    merged_touched = list(dict.fromkeys([
        *(getattr(args, "touched_paths", None) or ()),
        *helpers["detect_touched_paths"](rig.rig_dir, args.id),
    ]))
    ok, msg = rig.complete_task(
        task_id=args.id,
        agent=args.agent,
        verifier=args.verifier,
        allow_self_approval=args.allow_self_approval,
        session_id=getattr(args, "session_id", None),
        evidence_paths=args.evidence,
        touched_paths=merged_touched or None,
        model_id=args.model,
        follow_ups=getattr(args, "follow_ups", None),
        follow_up_ids_out=fu_ids,
        diff_metrics=done_metrics,
        check_code_health=bool(getattr(args, "check_code_health", False)),
    )
    if not ok:
        print(f"[ERROR] Failed to complete task {args.id}: {msg}", file=sys.stderr)
        return 1
    friction_notes = getattr(args, "friction_notes", None)
    friction_count = rig.record_friction(args.id, args.agent, "done", friction_notes) if friction_notes else 0
    res: dict[str, Any] = {
        "ok": True,
        "task_id": args.id,
        "message": msg,
        "next_workflow_step": rig.get_next_workflow_step(args.id),
    }
    if fu_ids:
        res["follow_up_ids"] = fu_ids
    if friction_count:
        res["friction_recorded"] = friction_count
    if getattr(args, "compact", False):
        print(json.dumps(res, separators=(",", ":")))
    else:
        print(json.dumps(res, indent=2))
    return 0


def _run_task_command(args: argparse.Namespace, rig: Any, helpers: Mapping[str, Any]) -> int:
    sub = args.subcommand
    if sub in ("create", "list", "get"):
        return _run_task_create_or_read(args, rig)
    if sub in ("claim", "fail"):
        return _run_task_claim_or_fail(args, rig)
    if sub == "done":
        return _run_task_done(args, rig, helpers)
    if sub in ("review", "approve"):
        return helpers["handle_review_approve"](args, rig)
    return 0


def _run_audit_or_board(args: argparse.Namespace, rig: Any) -> int:
    if args.command == "audit":
        if args.subcommand == "log":
            entry_hash = rig.log_audit(
                task_id=args.task,
                action=args.action,
                agent=args.agent,
                verification_status=args.status,
                payload=args.payload,
            )
            print(f"Logged audit entry: {entry_hash}")
            return 0
        ok, msg = rig.verify_audit_chain()
        if ok:
            print(f"Audit verification PASSED: {msg}")
            return 0
        print(f"[ERROR] Audit verification FAILED: {msg}", file=sys.stderr)
        return 1
    if args.command == "board" and args.subcommand == "sync":
        path = rig.sync_board()
        print(f"Board synchronized: {path}")
        return 0
    return 0


def dispatch_stateful_command(
    args: argparse.Namespace,
    rig: Any,
    helpers: Mapping[str, Any],
) -> int:
    """Dispatch stateful StigmeRig CLI commands after database verification."""
    if args.command == "plan" and getattr(args, "subcommand", None) == "advance":
        from stigmerig.plan import run_plan_command

        return run_plan_command(args, rig)
    if args.command == "worktree" and args.subcommand == "prune":
        payload = json.dumps(
            helpers["prune_worktrees"](rig, helpers["repo_root"], args.delete_branches, args.dry_run),
            indent=2,
        )
        if args.output is not None:
            helpers["write_output"](args.output, payload + "\n", rig.rig_dir)
        print(payload)
        return 0
    if args.command == "task":
        return _run_task_command(args, rig, helpers)
    if args.command in ("audit", "board"):
        return _run_audit_or_board(args, rig)
    if args.command == "telemetry":
        return helpers["run_telemetry"](args, rig)
    if args.command == "refocus":
        return helpers["run_refocus"](args, rig)
    return 0
