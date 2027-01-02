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

from stigmerig.cli_fast_parse import (
    _fast_parse_doctor,
    _fast_parse_gate,
    _fast_parse_guide,
    _fast_parse_policy,
    _fast_parse_policy_explain,
    _fast_parse_refocus,
    _fast_parse_telemetry_bundle,
    _fast_parse_traps_scan,
    _fast_parse_ui,
    _fast_parse_version,
)

from stigmerig.safe_io import GIT_ENV_STRIP as _GIT_ENV_STRIP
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
        _collect(_git_output_lines(ws_root, clean_env, "-c", "core.quotepath=false", "diff", "--name-only", "HEAD", "--", ".", *_GIT_EXCLUDE_PATHSPECS))
    else:
        _collect(_git_output_lines(ws_root, clean_env, "-c", "core.quotepath=false", "diff", "--cached", "--name-only", "--", ".", *_GIT_EXCLUDE_PATHSPECS))
        _collect(_git_output_lines(ws_root, clean_env, "-c", "core.quotepath=false", "diff", "--name-only", "--", ".", *_GIT_EXCLUDE_PATHSPECS))
    _collect(_git_output_lines(ws_root, clean_env, "-c", "core.quotepath=false", "ls-files", "--others", "--exclude-standard", "--", ".", *_GIT_EXCLUDE_PATHSPECS))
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
    "policy",
    "doctor",
    "version",
    "hook",
})


def _add_flags_cd(p: Any, specs: Sequence[tuple[Any, ...]]) -> Any:
    for item in specs:
        flags = item[0] if isinstance(item[0], tuple) else (item[0],)
        p.add_argument(*flags, **item[1])
    return p


def add_escalation_parser(subparsers: Any) -> None:
    """Register `stigmerig escalation` subcommands (`list`, `resolve`, `promote`, `check`, `simulate`, `export`)."""
    esc_sub = subparsers.add_parser("escalation", help="Inspect, resolve, promote, simulate, and export escalation precedents").add_subparsers(dest="subcommand", required=True)
    _add_flags_cd(esc_sub.add_parser("list", help="List recorded escalation precedents"), (
        ("--scope-glob", {"default": None, "help": "Filter by exact scope glob"}),
        ("--decision-class", {"default": None, "help": "Filter by decision class"}),
        ("--limit", {"type": int, "default": 100, "help": "Maximum precedents to list"}),
        ("--json", {"action": "store_true", "default": False, "help": "Emit structured JSON"}),
    ))
    _add_flags_cd(esc_sub.add_parser("resolve", help="Record an operator resolution precedent"), (
        ("--task", {"default": "PREFLIGHT", "help": "Task ID context (default: PREFLIGHT)"}),
        ("--scope-glob", {"required": True, "help": "Target scope glob"}),
        ("--decision-class", {"default": "general", "help": "Decision class (default: general)"}),
        ("--disposition", {"required": True, "choices": ("approve_once", "approve_and_delegate_scope", "reject_always_ask", "rollback")}),
        ("--rationale", {"required": True, "help": "Human rationale for resolution"}),
        ("--principal", {"required": True, "help": "Typed principal (<kind>:<id>)"}),
        ("--expires-days", {"type": int, "default": None, "help": "Optional TTL days override"}),
        ("--proposed-action", {"default": "proceed", "help": "Proposed action label"}),
        ("--json", {"action": "store_true", "default": False, "help": "Emit structured JSON"}),
    ))
    _add_flags_cd(esc_sub.add_parser("promote", help="Promote scope to delegated_auto after threshold approvals"), (
        ("--scope-glob", {"required": True, "help": "Target scope glob"}),
        ("--decision-class", {"default": "general", "help": "Decision class (default: general)"}),
        ("--principal", {"required": True, "help": "Typed approver principal"}),
        ("--min-approvals", {"type": int, "default": None, "help": "Minimum approvals override"}),
        ("--expires-days", {"type": int, "default": None, "help": "Delegation TTL days"}),
        ("--task", {"default": "PREFLIGHT", "help": "Task ID context"}),
        ("--rationale", {"default": None, "help": "Promotion rationale"}),
        ("--json", {"action": "store_true", "default": False, "help": "Emit structured JSON"}),
    ))
    for cmd_name, help_txt in (("check", "Check escalation band for scope"), ("simulate", "Dry-run escalation band without DB writes")):
        _add_flags_cd(esc_sub.add_parser(cmd_name, help=help_txt), (
            ("--scope", {"required": True, "help": "Repo-relative path to check"}),
            ("--decision-class", {"default": "general", "help": "Decision class (default: general)"}),
            ("--tags", {"default": "", "help": "Comma-separated task tags"}),
            ("--fan-in", {"type": int, "default": None, "help": "Optional explicit fan-in override"}),
            ("--json", {"action": "store_true", "default": False, "help": "Emit structured JSON"}),
        ))
    _add_flags_cd(esc_sub.add_parser("export", help="Export versioned escalation precedents"), (
        ("--scope-glob", {"default": None, "help": "Filter by scope glob"}),
        ("--jsonl", {"action": "store_true", "default": False, "help": "Emit schema_version=1 JSONL lines"}),
        ("--json", {"action": "store_true", "default": False, "help": "Emit structured JSON array"}),
    ))


def register_extra_subcommands(subparsers: Any) -> None:
    """Extension hook for Phase 2+ subcommands registered lazily."""
    from stigmerig.gate import add_gate_parser
    from stigmerig.policy import add_policy_parser
    from stigmerig.versioning import add_version_parser

    add_gate_parser(subparsers); add_policy_parser(subparsers); add_version_parser(subparsers); add_escalation_parser(subparsers)
    _add_hook_parser(subparsers)
    _add_flags_cd(subparsers.add_parser("pushback", help="Run deterministic preflight pushback tripwires").add_subparsers(dest="subcommand", required=True).add_parser("check", help="Evaluate pushback tripwires on target paths"), (
        ("--paths", {"nargs": "+", "required": True, "help": "Target relative paths to analyze"}),
        ("--task", {"default": None, "help": "Optional task ID context"}),
        ("--new-subsystem", {"action": "store_true", "default": False, "help": "Flag new subsystem creation"}),
        ("--json", {"action": "store_true", "default": False, "help": "Emit structured JSON payload"}),
    ))
    _add_flags_cd(subparsers.add_parser("press", help="Render Post, Journal, and Front Page progress digests"), (
        ("--scope", {"choices": ("front_page", "journal", "post"), "default": "front_page", "help": "Digest tier"}),
        ("--id", {"default": None, "help": "Epic ID (journal) or Task ID (post)"}),
        ("--format", {"choices": ("json", "markdown"), "default": "json", "help": "Output format"}),
        ("--limit", {"type": int, "default": None, "help": "Cap front_page journals to top N active epics"}),
        ("--include-markdown", {"action": "store_true", "default": False, "help": "Include markdown fields in front_page JSON output"}),
        ("--include-posts", {"action": "store_true", "default": False, "help": "Include nested posts and unassigned_posts in front_page JSON output"}),
        ("--federate", {"nargs": "?", "const": "__FLAG__", "action": "append", "default": None, "dest": "federate_rigs", "help": "Enable federated front_page digest (optionally pass repeatable rig_dir)"}),
        ("--rig", {"action": "append", "default": None, "dest": "extra_rigs", "help": "Repeatable rig_dir for federated Press digest"}),
        ("--allow-personal", {"action": "store_true", "default": False, "help": "Include personal-tagged tasks in Press digest"}),
        ("--strict", {"action": "store_true", "default": False, "help": "Fail closed (exit 1) when federated policy_status is FAIL, budget_status is halt/error, or audit chain is degraded"}),
        ("--snapshot", {"action": "store_true", "default": False, "help": "Emit versioned v1 federated snapshot envelope with canonical SHA-256 digest and Cowan <= 4 chunks (strict exit 0/1/2)"}),
        ("--min-repos", {"type": int, "default": None, "dest": "min_repos", "help": "Minimum valid repos required when --snapshot --strict is set"}),
        ("--json", {"action": "store_true", "default": False, "help": "Emit structured JSON digest (alias for --format json)"}),
        ("--output", {"default": None, "help": "Output file path (prints to stdout if omitted)"}),
    ))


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
    """Parse common stateless invocations without importing argparse."""
    parsed = _parse_rig_dir_prefix(raw_argv)
    if parsed is None:
        return None
    rig_dir, rest = parsed
    if not rest:
        return None
    top_dispatch = {
        "guide": _fast_parse_guide,
        "gate": _fast_parse_gate,
        "ui": _fast_parse_ui,
        "refocus": _fast_parse_refocus,
        "policy": _fast_parse_policy,
        "doctor": _fast_parse_doctor,
        "version": _fast_parse_version,
    }
    fn = top_dispatch.get(rest[0])
    if fn is not None:
        return fn(rig_dir, rest[1:])
    if len(rest) >= 2 and rest[0] == "telemetry" and rest[1] == "bundle":
        return _fast_parse_telemetry_bundle(rig_dir, rest[2:])
    if len(rest) >= 2 and rest[0] == "traps" and rest[1] == "scan":
        return _fast_parse_traps_scan(rig_dir, rest[2:])
    return None


def _check_bundle_flag_conflicts(args: Any) -> None:
    vb = getattr(args, "verify_bundle", None)
    vm = getattr(args, "verify_manifest", None)
    mf = bool(getattr(args, "manifest", False))
    min_entries = _parse_min_entries_arg(args)
    if vb is not None and mf:
        raise ValueError("Cannot combine --verify-bundle with --manifest")
    if vm is not None and mf:
        raise ValueError("Cannot combine --verify-manifest with --manifest")
    if min_entries is not None and vb is None and vm is None:
        raise ValueError("--min-entries requires --verify-bundle or --verify-manifest")


def _build_bundle_manifest(bundle: dict[str, Any]) -> dict[str, Any]:
    audit = bundle.get("audit") or {}
    raw_entries = audit.get("entries")
    entries = raw_entries if isinstance(raw_entries, int) and not isinstance(raw_entries, bool) and raw_entries >= 0 else 0
    return {
        "schema_version": 1,
        "manifest_type": "stigmerig.governance.bundle.manifest.v1",
        "bundle_type": str(bundle.get("bundle_type") or "stigmerig.governance.bundle.v1"),
        "generated_at": bundle.get("generated_at"),
        "ok": bundle.get("ok") is True,
        "degraded": bool(bundle.get("degraded", False)),
        "bundle_sha256": str(bundle.get("content_sha256") or ""),
        "audit_merkle_root": str(audit.get("merkle_root") or ""),
        "audit_entries": entries,
    }


def _validate_bundle_output_path(raw_output: str) -> None:
    from stigmerig.db import _is_link_or_junction

    if not isinstance(raw_output, str) or not raw_output.strip():
        raise ValueError("Bundle output path must be non-empty")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_output):
        raise ValueError("Bundle output path contains control characters")
    cand = Path(raw_output)
    if ".." in cand.parts:
        raise ValueError("Bundle output path cannot contain parent traversal ('..')")
    abs_cand = Path(os.path.abspath(str(cand)))
    if any(_is_link_or_junction(p) for p in (cand, *cand.parents, abs_cand, *abs_cand.parents)):
        raise ValueError("Bundle output path cannot traverse or target symlinks or junctions")


def _emit_verify_result(
    res: dict[str, Any],
    out_path: Optional[str],
    write_output: Any,
    rig_dir: Optional[Path] = None,
) -> int:
    payload = json.dumps(res, indent=2)
    if out_path is not None:
        write_output(out_path, payload + "\n", rig_dir)
    print(payload)
    return 0 if res.get("verified") is True else 1


def _verify_bundle_cli(
    verify_path: str,
    out_path: Optional[str],
    write_output: Any,
    rig_dir: Optional[Path] = None,
    min_entries: Optional[int] = None,
) -> int:
    from stigmerig.ui_actions import verify_governance_bundle

    bundle_data, err_code = _load_safe_json_object(verify_path, noun="bundle")
    res = verify_governance_bundle(bundle_data, error_override=err_code, min_entries=min_entries)
    return _emit_verify_result(res, out_path, write_output, rig_dir=rig_dir)


def _verify_bundle_pair_cli(
    bundle_path: str,
    manifest_path: str,
    out_path: Optional[str],
    write_output: Any,
    rig_dir: Optional[Path] = None,
    min_entries: Optional[int] = None,
) -> int:
    from stigmerig.ui_actions import verify_governance_bundle_pair

    bundle_data, b_err = _load_safe_json_object(bundle_path, noun="bundle")
    manifest_data, m_err = _load_safe_json_object(manifest_path, noun="manifest")
    res = verify_governance_bundle_pair(bundle_data, manifest_data, bundle_error=b_err, manifest_error=m_err, min_entries=min_entries)
    return _emit_verify_result(res, out_path, write_output, rig_dir=rig_dir)


def run_verify_bundle_stateless(args: Any, write_output: Any, rig_dir: Optional[Path] = None) -> int:
    """Verify a saved governance bundle (and optional manifest) offline without touching any DB."""
    _check_bundle_flag_conflicts(args)
    min_entries = _parse_min_entries_arg(args)
    out_path = getattr(args, "output", None)
    if out_path is not None:
        _validate_bundle_output_path(out_path)
        write_output(out_path, None, rig_dir)
    verify_bundle = getattr(args, "verify_bundle")
    verify_manifest = getattr(args, "verify_manifest", None)
    if verify_manifest is not None:
        return _verify_bundle_pair_cli(verify_bundle, verify_manifest, out_path, write_output, rig_dir=rig_dir, min_entries=min_entries)
    return _verify_bundle_cli(verify_bundle, out_path, write_output, rig_dir=rig_dir, min_entries=min_entries)


def _verify_bundle_manifest_cli(
    verify_path: str,
    rig: Any,
    out_path: Optional[str],
    write_output: Any,
    min_entries: Optional[int] = None,
) -> int:
    from stigmerig.ui_actions import _attach_failed_floor, _guard_rig_dir_paths, verify_governance_bundle_manifest

    raw_rig = getattr(rig, "_raw_rig_dir", None)
    inp_rig = getattr(rig, "_input_rig_dir", None)
    _guard_rig_dir_paths(rig.rig_dir, raw_rig, inp_rig)
    manifest_data, err_code = _load_safe_json_object(verify_path, noun="manifest")
    override = (err_code or "invalid_manifest_json") if (err_code is not None or manifest_data is None) else None
    res = verify_governance_bundle_manifest(
        rig.rig_dir,
        manifest_data,
        raw_rig_dir=raw_rig,
        input_rig_dir=inp_rig,
        min_entries=min_entries,
        error_override=override,
    )
    return _emit_verify_result(res, out_path, write_output, rig_dir=rig.rig_dir)


def _run_telemetry_bundle(args: Any, rig: Any, write_output: Any) -> int:
    from stigmerig.ui_actions import build_governance_bundle

    _check_bundle_flag_conflicts(args)
    min_entries = _parse_min_entries_arg(args)
    out_path = getattr(args, "output", None)
    if out_path is not None:
        _validate_bundle_output_path(out_path)
    verify_bundle = getattr(args, "verify_bundle", None)
    verify_path = getattr(args, "verify_manifest", None)
    if verify_bundle is not None and verify_path is not None:
        return _verify_bundle_pair_cli(verify_bundle, verify_path, out_path, write_output, rig_dir=rig.rig_dir, min_entries=min_entries)
    if verify_bundle is not None:
        return _verify_bundle_cli(verify_bundle, out_path, write_output, rig_dir=rig.rig_dir, min_entries=min_entries)
    if verify_path is not None:
        return _verify_bundle_manifest_cli(verify_path, rig, out_path, write_output, min_entries=min_entries)
    bundle = build_governance_bundle(
        rig.rig_dir,
        raw_rig_dir=getattr(rig, "_raw_rig_dir", None),
        input_rig_dir=getattr(rig, "_input_rig_dir", None),
    )
    out_obj = _build_bundle_manifest(bundle) if getattr(args, "manifest", False) else bundle
    payload = json.dumps(out_obj, indent=2)
    if out_path is not None:
        write_output(out_path, payload + "\n", rig.rig_dir)
    print(payload)
    return 0












def _emit_version_payload(payload: Mapping[str, Any], lines: Sequence[str], as_json: bool) -> None:
    from stigmerig.versioning import format_version_cowan_text

    print(json.dumps(payload, indent=2) if as_json else format_version_cowan_text(lines))


def _load_version_context(raw_rig: Path) -> tuple[Path, Any]:
    from stigmerig.safe_io import has_ancestor_reparse_link, is_reparse_or_junction, read_regular_nonlink_json
    from stigmerig.versioning import VersioningConfig, load_versioning_config

    rig_json = raw_rig / "rig.json"
    if has_ancestor_reparse_link(rig_json) or is_reparse_or_junction(rig_json):
        raise ValueError("Symlink or junction blocked for rig.json")
    for sdir in (raw_rig, raw_rig.parent):
        if (sdir / "DO_NOT_READ_UNLESS_REQUESTED.md").exists():
            raise ValueError("Sentinel directory blocked for rig.json")
    if not rig_json.is_file():
        return raw_rig.resolve().parent, VersioningConfig()
    raw = read_regular_nonlink_json(rig_json)
    cfg = load_versioning_config(raw)
    return raw_rig.resolve().parent, (cfg if cfg is not None else VersioningConfig())


def _handle_version_check(args: Any, ws_root: Path, cfg: Any) -> int:
    from stigmerig.versioning import check_version_targets

    rep = check_version_targets(ws_root, cfg)
    targets = [{"path": m.path, "format": m.format, "versions": list(m.versions), "ok": m.ok, "issue": m.issue} for m in rep.targets]
    payload = {"ok": rep.ok, "version": rep.version, "targets": targets, "changelog_ok": rep.changelog_ok, "issues": list(rep.issues)}
    lines = [f"VERSION CHECK [{'PASS' if rep.ok else 'FAIL'}] version={rep.version or 'none'} targets={len(targets)}"]
    for issue in rep.issues[:3]:
        lines.append(f"  - {issue}")
    _emit_version_payload(payload, lines, bool(getattr(args, "json", False)))
    return 0 if rep.ok else 1


def _compute_version_plan(args: Any, ws_root: Path, cfg: Any, current_str: str) -> tuple[Any, Optional[str]]:
    from stigmerig.versioning import classify_commits, compute_next_version, discover_last_tag, parse_version, read_commits_since

    cur = parse_version(current_str, cfg.scheme)
    level = str(getattr(args, "level", "auto"))
    pre = str(getattr(args, "pre", "rc"))
    if level == "auto":
        last_tag = discover_last_tag(ws_root, cfg)
        commits = read_commits_since(ws_root, last_tag)
        plan = compute_next_version(cur, classify_commits(commits), cfg, pre_label=pre)
    else:
        last_tag = None
        plan = compute_next_version(cur, level, cfg, pre_label=pre)
    return plan, last_tag


def _handle_version_next(args: Any, ws_root: Path, cfg: Any) -> int:
    from stigmerig.versioning import check_version_targets

    rep = check_version_targets(ws_root, cfg)
    if not rep.version:
        raise ValueError("Cannot determine current version: targets missing or drifted")
    plan, last_tag = _compute_version_plan(args, ws_root, cfg, rep.version)
    payload = {
        "ok": True, "current": plan.current_version, "next": plan.next_version,
        "level": plan.level, "reason": plan.reason, "human_required": plan.human_required,
        "last_tag": last_tag,
    }
    lines = [f"VERSION NEXT current={plan.current_version} next={plan.next_version or 'none'} level={plan.level}", f"  reason: {plan.reason}"]
    if plan.human_required:
        lines.append("  hold: human confirmation required (--confirm-major)")
    _emit_version_payload(payload, lines, bool(getattr(args, "json", False)))
    return 0


def _bump_result_payload(plan: Any, *, dry_run: bool, applied: bool, changes: list[dict[str, str]], blocked: Optional[str]) -> dict[str, Any]:
    return {
        "ok": blocked is None, "dry_run": dry_run, "applied": applied,
        "current": plan.current_version, "next": plan.next_version, "level": plan.level,
        "human_required": plan.human_required, "changes": changes, "blocked_reason": blocked,
    }


def _resolve_audit_task_id(raw_task: Optional[str], next_version: str) -> str:
    from stigmerig.db_helpers import TASK_ID_PATTERN

    if raw_task is not None:
        if not isinstance(raw_task, str) or not TASK_ID_PATTERN.fullmatch(raw_task):
            raise ValueError(f"Invalid --task ID: {raw_task!r}")
        return raw_task
    cand = f"VERSION-{next_version}"
    if TASK_ID_PATTERN.fullmatch(cand):
        return cand
    import hashlib

    return f"VERSION-{hashlib.sha256(next_version.encode('utf-8')).hexdigest()[:12]}"


def _apply_bump_with_audit(raw_rig: Path, args: Any, plan: Any, staged: list[Any], cfg: Any) -> None:
    from stigmerig.db import StigmeRigDB
    from stigmerig.versioning import apply_staged_changes

    task_id = _resolve_audit_task_id(getattr(args, "task", None), plan.next_version)
    db = StigmeRigDB(rig_dir=raw_rig)
    audit_payload = json.dumps({
        "old": plan.current_version, "new": plan.next_version, "level": plan.level,
        "reason": plan.reason, "confirm_major": bool(getattr(args, "confirm_major", False)),
        "targets": [s.rel_path for s in staged],
    })
    apply_staged_changes(staged, on_commit=lambda: db.log_audit(task_id, "version_bumped", "cli", "verified", audit_payload))


def _bump_error_label(exc: BaseException) -> str:
    from stigmerig.versioning import DriftError, RollbackError

    if isinstance(exc, DriftError):
        return "DRIFT"
    if isinstance(exc, RollbackError):
        return "ROLLBACK-FAILED"
    return "ROLLBACK"


def _bump_precheck_error(do_dry: bool, do_apply: bool, raw_rig: Path) -> Optional[str]:
    if do_dry and do_apply:
        return "--dry-run cannot be combined with --apply"
    if do_apply:
        from stigmerig.safe_io import has_ancestor_reparse_link, is_reparse_or_junction

        adb = raw_rig / "audit.db"
        if has_ancestor_reparse_link(adb) or is_reparse_or_junction(adb) or not adb.is_file():
            return "audit.db missing or unsafe; run stigmerig init"
    return None


def _bump_policy_block(args: Any, ws_root: Path, cfg: Any, plan: Any) -> Optional[str]:
    from stigmerig.versioning import check_changelog_entry

    if plan.human_required and not bool(getattr(args, "confirm_major", False)):
        return "human hold"
    if cfg.require_changelog_entry and not check_changelog_entry(ws_root, cfg, plan.next_version):
        return "missing changelog entry"
    return None


def _handle_version_bump(args: Any, raw_rig: Path, ws_root: Path, cfg: Any) -> int:
    from stigmerig.versioning import check_version_targets, stage_version_bump

    do_dry, do_apply, as_json = bool(getattr(args, "dry_run", False)), bool(getattr(args, "apply", False)), bool(getattr(args, "json", False))
    if (pre_err := _bump_precheck_error(do_dry, do_apply, raw_rig)) is not None:
        _emit_version_payload({"ok": False, "error": pre_err}, [f"[ERROR] {pre_err}"], as_json)
        return 2
    rep = check_version_targets(ws_root, cfg)
    if not rep.version:
        _emit_version_payload({"ok": False, "dry_run": not do_apply, "applied": False, "current": None, "next": None, "level": "none", "human_required": False, "changes": [], "blocked_reason": "target drift"}, ["VERSION BUMP [BLOCKED] target drift"], as_json)
        return 1
    plan, _ = _compute_version_plan(args, ws_root, cfg, rep.version)
    if not plan.next_version:
        _emit_version_payload(_bump_result_payload(plan, dry_run=not do_apply, applied=False, changes=[], blocked="nothing to release"), ["VERSION BUMP [BLOCKED] nothing to release"], as_json)
        return 1
    if do_apply and (blk := _bump_policy_block(args, ws_root, cfg, plan)) is not None:
        _emit_version_payload(_bump_result_payload(plan, dry_run=False, applied=False, changes=[], blocked=blk), [f"VERSION BUMP [BLOCKED] {blk}"], as_json)
        return 1
    staged = stage_version_bump(ws_root, cfg, plan.next_version)
    changes = [{"path": s.rel_path, "from": plan.current_version, "to": plan.next_version} for s in staged]
    if not do_apply:
        _emit_version_payload(_bump_result_payload(plan, dry_run=True, applied=False, changes=changes, blocked=None), [f"VERSION BUMP [DRY-RUN] {plan.current_version} -> {plan.next_version} ({len(changes)} files)"], as_json)
        return 0
    try:
        _resolve_audit_task_id(getattr(args, "task", None), plan.next_version)
        _apply_bump_with_audit(raw_rig, args, plan, staged, cfg)
    except Exception as exc:
        _emit_version_payload(_bump_result_payload(plan, dry_run=False, applied=False, changes=changes, blocked=str(exc)), [f"VERSION BUMP [{_bump_error_label(exc)}] {exc}"], as_json)
        return 1
    _emit_version_payload(_bump_result_payload(plan, dry_run=False, applied=True, changes=changes, blocked=None), [f"VERSION BUMP [APPLIED] {plan.current_version} -> {plan.next_version} ({len(changes)} files)"], as_json)
    return 0


def _handle_version_manifest(args: Any, raw_rig: Path, ws_root: Path) -> int:
    import json
    from stigmerig.versioning import build_release_manifest

    as_json = bool(getattr(args, "json", False))
    manifest = build_release_manifest(
        ws_root,
        witness_path=getattr(args, "witness", None),
        rig_dir=raw_rig,
    )
    rendered = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    out_path = getattr(args, "output", None)
    if out_path:
        Path(out_path).write_text(rendered, encoding="utf-8")
    if as_json:
        print(rendered)
    else:
        _emit_version_payload(
            manifest,
            [f"VERSION MANIFEST v{manifest['version']} files={len(manifest['files'])} bytes={len(rendered.encode('utf-8'))}"],
            False,
        )
    return 0


def run_version_command(args: Any, raw_rig: Path) -> int:
    """Execute `stigmerig version check|next|bump|manifest` without touching DB unless bump --apply."""
    as_json = bool(getattr(args, "json", False))
    try:
        sub = getattr(args, "subcommand", None)
        if sub == "manifest":
            ws_root = raw_rig.resolve().parent if raw_rig.name == ".stigmerig" else Path.cwd()
            return _handle_version_manifest(args, raw_rig, ws_root)
        ws_root, cfg = _load_version_context(raw_rig)
        if sub == "check":
            return _handle_version_check(args, ws_root, cfg)
        if sub == "next":
            return _handle_version_next(args, ws_root, cfg)
        if sub == "bump":
            return _handle_version_bump(args, raw_rig, ws_root, cfg)
        raise ValueError(f"Unknown version subcommand: {sub!r}")
    except ValueError as exc:
        _emit_version_payload({"ok": False, "error": str(exc)}, [f"[ERROR] {exc}"], as_json)
        return 2


_STATELESS_PARSER_TABLE: dict[str, tuple[str, str]] = {
    "guide": ("stigmerig.guide", "add_guide_parser"),
    "plan": ("stigmerig.plan", "add_plan_parser"),
    "traps": ("stigmerig.traps_cli", "add_traps_parser"),
    "health": ("stigmerig.health", "add_health_parser"),
    "secrets": ("stigmerig.leaks", "add_secrets_parser"),
    "install": ("stigmerig.skills_installer", "add_install_parser"),
    "gate": ("stigmerig.gate", "add_gate_parser"),
    "ui": ("stigmerig.ui_lifecycle", "add_ui_parser"),
    "policy": ("stigmerig.policy", "add_policy_parser"),
    "version": ("stigmerig.versioning", "add_version_parser"),
}


def _add_hook_parser(subparsers: Any) -> None:
    """Register `stigmerig hook pre-tool` subcommand parser."""
    hook_sub = subparsers.add_parser("hook", help="Run fail-closed client hook guards").add_subparsers(dest="subcommand", required=True)
    _add_flags_cd(hook_sub.add_parser("pre-tool", help="Evaluate PreToolUse stdin JSON payload"), (
        ("--client", {"choices": ("claude", "antigravity", "cursor", "generic"), "default": "generic", "help": "Hook client dialect"}),
        ("--json", {"action": "store_true", "default": False, "help": "Emit structured JSON decision"}),
    ))


def _register_inline_stateless_parser(cmd: str, subparsers: Any) -> bool:
    if cmd == "hook":
        _add_hook_parser(subparsers)
        return True
    if cmd == "mcp":
        p_mcp = subparsers.add_parser("mcp", help="Run native stdio MCP server")
        for flag, opts in (
            ("--root", {"default": "."}), ("--allow-rig", {"action": "append", "default": None}),
            ("--timeout", {"type": int, "default": 30}), ("--surface", {"choices": ("full", "compact"), "default": "full"}),
        ):
            p_mcp.add_argument(flag, **opts)
        return True
    if cmd == "doctor":
        p_doc = subparsers.add_parser("doctor", help="Run read-only 4-chunk Cowan health triage")
        for flag in ("--json", "--compact", "--fix-preview", "--guided", "--fix", "--dry-run", "--check-skills", "--release-check", "--check-python-compat", "--markdown", "--strict"):
            p_doc.add_argument(flag, action="store_true", default=False)
        p_doc.add_argument("--output", default=None)
        return True
    return False


def build_single_stateless_parser(cmd: str) -> Any:
    """Construct a minimal ArgumentParser loading only the requested stateless subcommand."""
    import argparse
    import importlib

    class _HintArgumentParser(argparse.ArgumentParser):
        def error(self, message: str) -> Any:
            print(f"Fix: run '{self.prog} --help'", file=sys.stderr)
            super().error(message)

    parser = _HintArgumentParser(prog="stigmerig", description="Sovereign local-first multi-agent stigmergy coordination engine")
    parser.add_argument("--rig-dir", type=str, default=None)
    subparsers = parser.add_subparsers(dest="command", required=True, parser_class=_HintArgumentParser)
    if _register_inline_stateless_parser(cmd, subparsers):
        return parser
    if cmd == "checkpoint":
        from stigmerig.gitops import add_gitops_parsers

        wt_sub = subparsers.add_parser("worktree").add_subparsers(dest="subcommand", required=True)
        add_gitops_parsers(subparsers, wt_sub)
    elif (spec := _STATELESS_PARSER_TABLE.get(cmd)) is not None:
        getattr(importlib.import_module(spec[0]), spec[1])(subparsers)
    return parser


def _claim_failure_detail(rig: Any, task_id: str, agent: str, *, ignore_backpressure: bool = False) -> tuple[str, str]:
    import datetime

    if not (task := rig.get_task(task_id)):
        return "TASK_NOT_FOUND", "task not found"
    if (status := task.get("status")) not in ("todo", "working"):
        return "INVALID_STATUS", f"non-claimable status '{status}'"
    holder, lease_until = task.get("claimed_by"), task.get("lease_until")
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if holder and holder != agent and lease_until and lease_until >= now_iso:
        return "LEASE_CONFLICT", f"active lease held by '{holder}' until {lease_until}; Fix: run 'stigmerig task claim --next --agent {agent}'"
    if status == "todo" and not ignore_backpressure:
        max_rev = rig._load_rig_config().get("max_pending_review")
        if max_rev is not None:
            pending = len(rig.list_tasks(status="review"))
            if pending >= int(max_rev):
                return "REVIEW_BACKPRESSURE", f"Review backpressure active ({pending}/{max_rev} pending review); Fix: verify/approve a review task or pass --force-backpressure"
    return "CAS_CONFLICT", "CAS version conflict"


def _claim_failure_reason(rig: Any, task_id: str, agent: str) -> str:
    return _claim_failure_detail(rig, task_id, agent)[1]


def _check_no_symlink_path(cand: Path, ws_ancs: set[Path], raw: str) -> None:
    """Reject symlinks and junctions on candidate path or its workspace ancestors."""
    from stigmerig.safe_io import is_reparse_or_junction

    abs_cand = Path(os.path.abspath(str(cand)))
    for check_p in (cand, abs_cand):
        if is_reparse_or_junction(check_p) or any(is_reparse_or_junction(anc) for anc in check_p.parents if anc not in ws_ancs):
            raise ValueError(f"--gate-receipt '{raw}' must not be or traverse a symlink or junction")


def _verify_gate_receipt_head_sha(parsed: dict[str, Any], ws_root: Path, raw: str) -> None:
    """Reject gate receipts carrying an invalid or stale head_sha relative to git HEAD."""
    if "head_sha" not in parsed:
        return
    raw_sha = parsed.get("head_sha")
    if not isinstance(raw_sha, str) or not raw_sha.strip():
        raise ValueError(f"--gate-receipt '{raw}' head_sha must be a non-empty string")
    if not (ws_root / ".git").exists():
        return
    import subprocess

    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(ws_root),
        capture_output=True, text=True, timeout=5, check=False,
    )
    head = proc.stdout.strip()
    if proc.returncode == 0 and head and raw_sha.strip().lower() != head.lower():
        raise ValueError(f"--gate-receipt '{raw}' head_sha '{raw_sha.strip()}' is stale (HEAD is {head[:12]})")


def validate_gate_receipt_path(raw: str, rig_dir: Path) -> Path:
    """Validate a repo-contained non-symlink JSON gate receipt path and schema."""
    ws_root = rig_dir.parent.resolve()
    cand = Path(raw) if Path(raw).is_absolute() else (ws_root / raw)
    _check_no_symlink_path(cand, {ws_root, *ws_root.parents}, raw)
    resolved = cand.resolve()
    if resolved == ws_root or not resolved.is_relative_to(ws_root):
        raise ValueError(f"--gate-receipt '{raw}' escapes workspace root")
    if any(p.rstrip(". ").lower() in {".git", ".worktrees", ".env"} or p.rstrip(". ").lower().startswith(".env.") for p in resolved.relative_to(ws_root).parts):
        raise ValueError(f"--gate-receipt '{raw}' targets a denied directory")
    if not resolved.is_file():
        raise ValueError(f"--gate-receipt '{raw}' does not exist")
    from stigmerig.safe_io import read_regular_nonlink_json

    parsed = read_regular_nonlink_json(resolved)
    req = ("secrets", "traps", "health_diff", "test_lock")
    if not isinstance(parsed, dict) or any(parsed.get(k) is not True for k in req):
        raise ValueError(f"--gate-receipt '{raw}' must be a JSON object with boolean keys {req} all set to true")
    if str(parsed.get("source") or "").strip().lower() == "cache":
        raise ValueError(f"--gate-receipt '{raw}' must not use cached receipt (source=cache)")
    _verify_gate_receipt_head_sha(parsed, ws_root, raw)
    return resolved


def build_closure_receipt_from_args(args: Any, rig_dir: Path) -> Optional[Any]:
    """Construct ClosureReceipt from CLI receipt flags when any receipt flag is supplied."""
    from stigmerig.rules import ClosureReceipt

    sub = getattr(args, "subcommand", None)
    summary = getattr(args, "summary", None)
    tradeoffs = tuple(str(x).strip() for x in (getattr(args, "tradeoffs", None) or ()) if str(x).strip())
    closure_reason = getattr(args, "closure_reason", None)
    raw_gr = getattr(args, "gate_receipt", None)
    has_extra = bool(tradeoffs or closure_reason is not None or raw_gr is not None)
    if not has_extra and (sub == "review" or summary is None):
        return None
    gate_receipt: Optional[dict[str, Any]] = None
    if raw_gr == "auto":
        from stigmerig.gate import run_gate_cached

        gate_receipt = run_gate_cached(rig_dir, mode="changed", task_id=getattr(args, "id", None))
    elif raw_gr is not None:
        from stigmerig.safe_io import read_regular_nonlink_json

        gate_receipt = read_regular_nonlink_json(validate_gate_receipt_path(raw_gr, rig_dir))
    ev_paths = tuple(str(p) for p in (getattr(args, "evidence", None) or ()) if p)
    return ClosureReceipt(
        summary=summary.strip() if isinstance(summary, str) and summary.strip() else None,
        tradeoffs=tradeoffs,
        closure_reason=closure_reason,
        gate_receipt=gate_receipt,
        evidence_paths=ev_paths,
        is_human_gated=(closure_reason == "escalation" and sub != "fail"),
    )


def _run_task_list(args: argparse.Namespace, rig: Any) -> int:
    compact_json = bool(getattr(args, "compact", False))
    as_json = bool(getattr(args, "json", False))
    if compact_json and not as_json:
        raise ValueError("--compact requires --json")
    active_only = args.status is None and not getattr(args, "include_all", False)
    team_filter = getattr(args, "team", None)
    allow_pers = bool(getattr(args, "allow_personal", False))
    if args.status == "waiting_human":
        from stigmerig.rules import classify_wait_state

        raw_blocked = rig.list_tasks(status="blocked", parent_id=args.parent, active_only=active_only, team=team_filter, allow_personal=allow_pers)
        tasks = [
            t
            for t in raw_blocked
            if classify_wait_state("blocked", [s.strip() for s in str(t.get("tags") or "").split(",") if s.strip()]) == "waiting_human"
        ]
    else:
        tasks = rig.list_tasks(status=args.status, parent_id=args.parent, active_only=active_only, team=team_filter, allow_personal=allow_pers)
    if getattr(args, "card", False):
        cards = [format_cli_review_card(build_cli_review_card(rig, str(t["id"]))) for t in tasks[:35]]
        print("\n\n".join(cards) if cards else "No tasks found.")
        return 0
    if getattr(args, "raw", False) or as_json:
        print(json.dumps(tasks, separators=(",", ":")) if compact_json else json.dumps(tasks, indent=2))
        return 0
    compact = [
        {"id": t["id"], "status": t["status"], "priority": t.get("priority"), "title": str(t.get("title") or "")[:72], "parent_id": t.get("parent_id"), "claimed_by": t.get("claimed_by")}
        for t in tasks[:35]
    ]
    print("[\n  " + ",\n  ".join(json.dumps(row) for row in compact) + "\n]" if compact else "[]")
    return 0


def _run_task_create_or_read(args: argparse.Namespace, rig: Any) -> int:
    if args.subcommand == "create":
        task = rig.create_task(
            task_id=args.id, title=args.title, parent_id=args.parent, tags=args.tags, author=args.author,
            archetype=args.archetype, priority=args.priority, team=getattr(args, "team", "default") or "default",
        )
        print(json.dumps(task, indent=2))
        return 0
    if args.subcommand == "list":
        return _run_task_list(args, rig)
    task = rig.get_task(args.id, allow_personal=bool(getattr(args, "allow_personal", False)))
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
        all_tasks = rig.list_tasks(status=None, parent_id=None, active_only=False, allow_personal=bool(getattr(args, "allow_personal", False)))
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
    from stigmerig.db_templates import resolve_execution_contract
    from stigmerig.traps_config import load_rig_config

    contract = resolve_execution_contract(load_rig_config(rig.rig_dir).get("execution_contract"), for_scaffold=False)
    dirty_fn = getattr(rig, "detect_dirty_locked_tests", None)
    dirty_tests = dirty_fn() if callable(dirty_fn) else []
    warn_msg = (
        f"Dirty locked test file(s) may block task review under enforce_test_lock: {', '.join(dirty_tests)}"
        if dirty_tests
        else ""
    )
    if getattr(args, "json", False):
        claimed = rig.get_task(tid) or {}
        payload: dict[str, object] = {
            "ok": True,
            "task_id": tid,
            "claimed_by": args.agent,
            "lease_until": claimed.get("lease_until"),
            "context_path": claimed.get("context_path"),
        }
        if include_claimed:
            payload["claimed"] = True
        if rubric := rig.get_high_friction_rubric(claimed):
            payload["high_friction_rubric"] = list(rubric)
        if contract is not None:
            payload["execution_contract"] = list(contract)
        if warn_msg:
            payload["warnings"] = [warn_msg]
        print(json.dumps(payload, indent=2))
    else:
        print(f"Task {tid} claimed by {args.agent}")
        if contract is not None:
            for line in contract:
                print(f"- {line}")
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
            err_code, reason = _claim_failure_detail(rig, args.id, args.agent, ignore_backpressure=args.force_backpressure)
            if getattr(args, "json", False):
                print(json.dumps({"ok": False, "task_id": args.id, "error_code": err_code, "reason": reason}, indent=2))
            else:
                print(f"[ERROR] Failed to claim task {args.id}: {reason}", file=sys.stderr)
            return 1
        return _emit_claim_success(args, rig, args.id)
    receipt = build_closure_receipt_from_args(args, rig.rig_dir)
    ok = rig.fail_task(task_id=args.id, agent=args.agent, reason=args.reason, receipt=receipt)
    if not ok:
        print(f"[ERROR] Failed to mark task {args.id} blocked", file=sys.stderr)
        return 1
    if friction_notes := getattr(args, "friction_notes", None):
        rig.record_friction(args.id, args.agent, "fail", friction_notes)
    print(f"Task {args.id} marked blocked: {args.reason}")
    return 0


def record_usage_from_args(rig: Any, args: Any, stage: str, agent: Optional[str]) -> Optional[dict[str, Any]]:
    """Persist optional token/cost/duration CLI usage metrics when any usage flag is set."""
    fields = {
        "tokens_in": getattr(args, "tokens_in", None),
        "tokens_out": getattr(args, "tokens_out", None),
        "cost_usd": getattr(args, "cost_usd", None),
        "duration_ms": getattr(args, "duration_ms", None),
    }
    if all(v is None for v in fields.values()):
        return None
    fields["model"] = getattr(args, "model", None) or os.environ.get("STIGMERIG_MODEL") or None
    fields["agent"] = agent
    return rig.record_task_usage(args.id, stage, fields)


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
    receipt = build_closure_receipt_from_args(args, rig.rig_dir)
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
        receipt=receipt,
        rework_rounds=int(getattr(args, "rework_rounds", 0)),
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
    if usage_rec := record_usage_from_args(rig, args, "done", args.agent):
        res["usage_recorded"] = usage_rec
    if getattr(args, "compact", False):
        print(json.dumps(res, separators=(",", ":")))
    else:
        print(json.dumps(res, indent=2))
    return 0


def _run_task_submit(args: argparse.Namespace, rig: Any) -> int:
    import hashlib

    gate_ok = True
    if bool(getattr(args, "gate_changed", False)):
        from stigmerig.gate import run_gate_cached

        gate_res = run_gate_cached(rig.rig_dir, mode="changed", task_id=args.id)
        gate_ok = bool(gate_res.get("ok", False))
        if not gate_ok:
            print(json.dumps({"ok": False, "id": args.id, "status": "working", "gate_ok": False, "evidence_sha256_prefix": "", "next_action": "fix_gate"}))
            return 1
    ev_paths = list(getattr(args, "evidence", None) or ())
    ev_prefix = ""
    if ev_paths:
        ev_p = Path(ev_paths[0])
        if ev_p.is_file():
            ev_prefix = hashlib.sha256(ev_p.read_bytes()).hexdigest()[:12]
    ok, _msg = rig.submit_for_review(args.id, args.agent, args.summary, evidence_paths=ev_paths or None)
    payload = {
        "ok": bool(ok),
        "id": args.id,
        "status": "review" if ok else "unchanged",
        "gate_ok": gate_ok,
        "evidence_sha256_prefix": ev_prefix,
        "next_action": "approve" if ok else "check_lease",
    }
    print(json.dumps(payload, separators=(",", ":") if getattr(args, "format", "terse") == "terse" else None))
    return 0 if ok else 1


def _run_task_cancel_or_defer(args: argparse.Namespace, rig: Any) -> int:
    is_cancel = args.subcommand == "cancel"
    if is_cancel:
        ok, msg = rig.transition_status(
            task_id=args.id, new_status="cancelled", agent=args.agent, reason=args.reason
        )
    else:
        ok, msg = rig.transition_status(
            task_id=args.id, new_status="todo", agent=args.agent, reason=args.reason, extra_tag="deferred"
        )
    if not ok:
        print(f"[ERROR] Failed to {args.subcommand} task {args.id}: {msg}", file=sys.stderr)
        return 1
    if getattr(args, "json", False):
        print(json.dumps({"ok": True, "task_id": args.id, "status": msg, "action": args.subcommand, "reason": args.reason}, indent=2))
    else:
        verb = "cancelled" if is_cancel else "deferred"
        print(f"Task {args.id} {verb}: {args.reason}")
    return 0


def _run_task_command(args: argparse.Namespace, rig: Any, helpers: Mapping[str, Any]) -> int:
    sub = args.subcommand
    if sub in ("create", "list", "get"):
        return _run_task_create_or_read(args, rig)
    if sub in ("claim", "fail"):
        return _run_task_claim_or_fail(args, rig)
    if sub in ("cancel", "defer"):
        return _run_task_cancel_or_defer(args, rig)
    if sub == "done":
        return _run_task_done(args, rig, helpers)
    if sub == "submit":
        return _run_task_submit(args, rig)
    if sub in ("review", "approve"):
        return helpers["handle_review_approve"](args, rig)
    return 0


def _verify_audit_witness_cli(args: argparse.Namespace, rig: Any) -> tuple[str, str, int]:
    from stigmerig.nist_report import verify_audit_witness

    min_entries = _parse_min_entries_arg(args)
    wit_data, err_code = _load_witness_receipt(args.verify_path)
    if err_code is not None or wit_data is None:
        res: dict[str, Any] = {
            "ok": False,
            "prefix_only": False,
            "anchor_verified": False,
            "error": err_code,
            "message": f"Witness load failed: {err_code}",
        }
    else:
        res = dict(verify_audit_witness(rig.rig_dir, wit_data))
    if min_entries is not None:
        chain = _fetch_audit_chain_detail(rig, min_entries)
        chain_raw_ok = bool(chain.get("ok", False))
        chain_ok = bool(chain.get("chain_ok", chain_raw_ok))
        live_entries = int(chain.get("entries", 0))
        floor_ok = live_entries >= min_entries
        res["chain_ok"] = chain_ok
        res["live_entries"] = live_entries
        res["min_entries"] = min_entries
        res["min_entries_ok"] = floor_ok
        res["ok"] = bool(res["ok"]) and chain_raw_ok and floor_ok
        if not chain_ok:
            res["message"] = f"{res.get('message', '')}; {chain.get('message', 'audit chain verification failed')}".lstrip("; ")
        elif not floor_ok:
            res["message"] = f"{res.get('message', '')}; live audit entries {live_entries} < min_entries {min_entries}".lstrip("; ")
    return json.dumps(res, indent=2), "witness verification", (0 if res["ok"] else 1)


def _run_audit_report_or_witness(args: argparse.Namespace, rig: Any, write_output: Any) -> int:
    from stigmerig.nist_report import (
        anchor_witness_to_git_tag,
        build_audit_witness,
        build_nist_compliance_report,
        evaluate_nist_report_assertions,
        render_nist_report_markdown,
    )

    if args.subcommand == "report":
        witness_path = getattr(args, "witness", None)
        if witness_path:
            wit_data, err_code = _load_witness_receipt(witness_path)
            if err_code is not None or wit_data is None:
                print(json.dumps({"ok": False, "error": err_code or "invalid_witness_receipt"}, indent=2))
                return 1
            base_rep = build_nist_compliance_report(rig.rig_dir, witness=wit_data)
        else:
            base_rep = build_nist_compliance_report(rig.rig_dir)
        rep, rc = evaluate_nist_report_assertions(
            base_rep,
            getattr(args, "require_controls", None),
            strict=bool(getattr(args, "strict", False)),
            min_entries=_parse_min_entries_arg(args),
        )
        body = json.dumps(rep, indent=2) if args.format == "json" else render_nist_report_markdown(rep)
        label = "NIST compliance report"
    elif getattr(args, "verify_path", None):
        body, label, rc = _verify_audit_witness_cli(args, rig)
    else:
        wit = build_audit_witness(rig.rig_dir)
        if getattr(args, "anchor_git_tag", None):
            wit = anchor_witness_to_git_tag(rig.rig_dir, wit, args.anchor_git_tag, sign=bool(getattr(args, "sign", False)))
        body = json.dumps(wit, indent=2)
        label, rc = "audit witness", (0 if wit["audit_chain"]["ok"] else 1)
    if args.output:
        write_output(args.output, body if body.endswith("\n") else body + "\n", rig.rig_dir)
        print(f"Wrote {label} to {args.output}")
    else:
        print(body)
    return rc


_MAX_WITNESS_BYTES: int = 1_048_576
_WITNESS_BAD_PARTS: frozenset[str] = frozenset({".git", ".worktrees", ".env"})


def _validate_safe_json_path(raw_path: str, noun: str = "witness") -> tuple[Optional[Path], Optional[str]]:
    from stigmerig.db import _is_link_or_junction

    if not isinstance(raw_path, str) or not raw_path.strip():
        return None, f"invalid_{noun}_path"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        return None, f"invalid_{noun}_path"
    cand = Path(raw_path)
    for part in cand.parts:
        norm = part.rstrip(". ").lower()
        if part == ".." or norm in _WITNESS_BAD_PARTS or norm.startswith(".env."):
            return None, f"{noun}_path_blocked"
    abs_cand = Path(os.path.abspath(str(cand)))
    if any(_is_link_or_junction(p) for p in (cand, *cand.parents, abs_cand, *abs_cand.parents)):
        return None, f"{noun}_symlink_blocked"
    return abs_cand, None


def _load_safe_json_object(
    raw_path: str, noun: str = "witness", max_bytes: int = _MAX_WITNESS_BYTES,
) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """Safely load a JSON object with traversal, link, O_NOFOLLOW, fstat, and bounded size guards."""
    from stigmerig.safe_io import open_regular_nonlink

    abs_cand, path_err = _validate_safe_json_path(raw_path, noun=noun)
    if path_err is not None or abs_cand is None:
        return None, path_err or f"invalid_{noun}_path"
    try:
        with open_regular_nonlink(abs_cand, "rb") as fh:
            raw_bytes = fh.read(max_bytes + 1)
    except ValueError as exc:
        msg = str(exc).lower()
        if any(tok in msg for tok in ("symlink", "junction", "not a regular", "eloop")):
            return None, f"{noun}_symlink_blocked"
        return None, f"{noun}_missing_or_unreadable"
    except OSError:
        return None, f"{noun}_missing_or_unreadable"
    if len(raw_bytes) > max_bytes:
        return None, f"{noun}_file_too_large"
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, f"invalid_{noun}_json"
    return (data, None) if isinstance(data, dict) else (None, f"invalid_{noun}_json")


def _load_witness_receipt(raw_path: str) -> tuple[Optional[dict[str, Any]], Optional[str]]:
    """Safely load a witness JSON receipt with traversal, link, and 1MB size guards."""
    return _load_safe_json_object(raw_path, noun="witness")


def _parse_min_entries_arg(args: Any) -> Optional[int]:
    val = getattr(args, "min_entries", None)
    if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val < 0):
        raise ValueError("--min-entries must be a non-negative integer (>= 0)")
    return val


def _fetch_audit_chain_detail(rig: Any, min_entries: Optional[int]) -> dict[str, Any]:
    return rig.verify_audit_chain_detailed() if min_entries is None else rig.verify_audit_chain_detailed(min_entries=min_entries)


def _run_audit_verify_chain_only(rig: Any, as_json: bool, min_entries: Optional[int]) -> int:
    if as_json:
        detail = _fetch_audit_chain_detail(rig, min_entries)
        print(json.dumps(detail, indent=2))
        return 0 if detail["ok"] else 1
    if min_entries is not None:
        detail = _fetch_audit_chain_detail(rig, min_entries)
        ok, msg = bool(detail["ok"]), str(detail["message"])
    else:
        ok, msg = rig.verify_audit_chain()
    if ok:
        print(f"Audit verification PASSED: {msg}")
        return 0
    print(f"[ERROR] Audit verification FAILED: {msg}", file=sys.stderr)
    return 1


def _run_audit_receipt(args: argparse.Namespace, rig: Any) -> int:
    from stigmerig.db_audit import NativeRequiredError, export_signed_receipt

    as_json = bool(getattr(args, "json", False))
    out_raw = getattr(args, "out", None)
    out_path = Path(out_raw) if out_raw else None
    try:
        envelope = export_signed_receipt(rig.rig_dir, int(args.entry_id), out_path=out_path)
    except NativeRequiredError as exc:
        print(json.dumps({"ok": False, "code": exc.code, "message": str(exc)}, indent=2))
        return 2
    except (OSError, ValueError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "code": "RECEIPT_SIGN_FAILED", "message": str(exc)}, indent=2) if as_json else f"[ERROR] {exc}", file=sys.stdout if as_json else sys.stderr)
        return 1
    if as_json:
        print(json.dumps(envelope, indent=2))
    else:
        print(f"Signed receipt exported for entry_id={args.entry_id} (key_id={envelope.get('key_id')})")
    return 0


def _run_audit_verify_receipt(args: argparse.Namespace, rig: Any) -> int:
    from stigmerig.db_audit import verify_signed_receipt

    as_json = bool(getattr(args, "json", False))
    res = verify_signed_receipt(
        Path(str(args.receipt)),
        rig_dir=rig.rig_dir,
        public_key_b64=getattr(args, "public_key", None),
    )
    if as_json:
        print(json.dumps(res, indent=2))
    else:
        stream = sys.stdout if res.get("ok") else sys.stderr
        print(f"Receipt verification {'PASSED' if res.get('ok') else 'FAILED'}: {res.get('code')} - {res.get('message')}", file=stream)
    return 0 if res.get("ok") else 1


def _run_audit_verify(args: argparse.Namespace, rig: Any) -> int:
    from stigmerig.nist_report import verify_audit_witness

    receipt_path = getattr(args, "receipt", None)
    if receipt_path:
        return _run_audit_verify_receipt(args, rig)
    witness_path = getattr(args, "witness", None)
    as_json = bool(getattr(args, "json", False))
    min_entries = _parse_min_entries_arg(args)
    if not witness_path:
        return _run_audit_verify_chain_only(rig, as_json, min_entries)
    chain = _fetch_audit_chain_detail(rig, min_entries)
    wit_data, err_code = _load_witness_receipt(witness_path)
    wit_res = (
        {"ok": False, "prefix_only": False, "anchor_verified": False, "message": f"Witness load failed: {err_code}"}
        if err_code is not None or wit_data is None
        else verify_audit_witness(rig.rig_dir, wit_data)
    )
    overall_ok = bool(chain["ok"]) and bool(wit_res["ok"])
    if as_json:
        payload = {**chain, "ok": overall_ok, "chain_ok": bool(chain.get("chain_ok", chain["ok"])), "witness": wit_res}
        print(json.dumps(payload, indent=2))
        return 0 if overall_ok else 1
    stream = sys.stdout if overall_ok else sys.stderr
    print(f"Audit verification {'PASSED' if chain['ok'] else 'FAILED'}: {chain['message']}", file=stream)
    print(f"Witness verification {'PASSED' if wit_res['ok'] else 'FAILED'}: {wit_res['message']}", file=stream)
    return 0 if overall_ok else 1


def _apply_summary_min_entries(summary: dict[str, Any], min_entries: Optional[int]) -> dict[str, Any]:
    """Attach anti-truncation floor metadata to audit summary without altering default schema."""
    if min_entries is None:
        return summary
    raw_entries = summary.get("entries", 0)
    entries = raw_entries if isinstance(raw_entries, int) and not isinstance(raw_entries, bool) else 0
    chain_ok = summary.get("ok") is True
    floor_ok = chain_ok and entries >= min_entries
    summary["min_entries"] = min_entries
    summary["min_entries_ok"] = floor_ok
    summary["ok"] = chain_ok and floor_ok
    if chain_ok and not floor_ok:
        summary["message"] = f"Audit entry count {entries} is below --min-entries {min_entries} (possible tail-truncation or rollback)"
    return summary


def _run_audit_summary(args: argparse.Namespace, rig: Any) -> int:
    min_entries = _parse_min_entries_arg(args)
    raw = rig.summarize_audit_log()
    summary = dict(raw) if isinstance(raw, dict) else {"ok": False, "error": "invalid_summary_shape"}
    summary = _apply_summary_min_entries(summary, min_entries)
    is_ok = summary.get("ok") is True
    if getattr(args, "json", False):
        print(json.dumps(summary, indent=2))
        return 0 if is_ok else 1
    status = "PASS" if is_ok else "FAIL"
    win = f"{summary.get('first_ts') or '-'}..{summary.get('last_ts') or '-'}"
    lines = [f"AUDIT SUMMARY | status={status} entries={summary.get('entries', 0)} root={summary.get('merkle_root_prefix', '-')} window={win}"]
    if summary.get("by_status"):
        pairs = " ".join(f"{k}={v}" for k, v in summary["by_status"].items())
        lines.append(f"  status: {pairs}")
    for item in summary.get("top_actions") or ():
        lines.append(f"  action {item['action']}: {item['count']}")
    if min_entries is not None and not is_ok and summary.get("message"):
        lines.append(f"  {summary['message']}")
    stream = sys.stdout if is_ok else sys.stderr
    print("\n".join(lines), file=stream)
    return 0 if is_ok else 1


def _run_audit_or_board(args: argparse.Namespace, rig: Any, write_output: Any = None) -> int:
    if args.command == "nist" and args.subcommand == "report":
        return _run_audit_report_or_witness(args, rig, write_output)
    if args.command == "audit":
        if args.subcommand == "log":
            if str(args.action or "").strip().lower().startswith("hook_"):
                print("[ERROR] Reserved audit action prefix 'hook_' cannot be logged manually", file=sys.stderr)
                return 1
            entry_hash = rig.log_audit(
                task_id=args.task,
                action=args.action,
                agent=args.agent,
                verification_status=args.status,
                payload=args.payload,
            )
            print(f"Logged audit entry: {entry_hash}")
            return 0
        if args.subcommand == "summary":
            return _run_audit_summary(args, rig)
        if args.subcommand == "receipt":
            return _run_audit_receipt(args, rig)
        if args.subcommand in ("report", "witness"):
            return _run_audit_report_or_witness(args, rig, write_output)
        return _run_audit_verify(args, rig)
    if args.command == "board" and args.subcommand == "sync":
        path = rig.sync_board()
        print(f"Board synchronized: {path}")
        return 0
    return 0


def _read_press_repo_id(rig_dir: Path) -> str:
    """Resolve collision-safe repo_id from raw rig.json override or git origin URL."""
    from stigmerig.db_helpers import _read_rig_json_strict
    from stigmerig.rules import sanitize_repo_id

    override: Optional[str] = None
    raw_cfg = _read_rig_json_strict(Path(rig_dir))
    if raw_cfg is not None and raw_cfg.get("repo_id") is not None:
        cand = raw_cfg["repo_id"]
        if not isinstance(cand, str) or not cand.strip() or not cand.isprintable() or len(cand.strip()) > 128:
            raise ValueError("rig.json repo_id must be a non-empty printable string <= 128 chars")
        override = cand.strip()
    ws_root = rig_dir.parent.resolve()
    clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
    remote_lines = _git_output_lines(ws_root, clean_env, "config", "--get", "remote.origin.url") if (ws_root / ".git").exists() else None
    return sanitize_repo_id(remote_lines[0].strip() if remote_lines else None, ws_root.name, override=override)


def _build_press_posture_summary(
    rig: Any,
    audit_ok: bool,
    include_posture: bool,
    rig_is_link: bool,
) -> dict[str, Any]:
    if not include_posture:
        return {"audit_chain_ok": audit_ok}
    from stigmerig.nist_report import _default_witness_posture
    from stigmerig.ui_actions import _degraded_escalation_posture, _safe_escalation_posture, _safe_witness_posture

    if rig_is_link:
        return {
            "audit_chain_ok": audit_ok,
            "budget_status": "error",
            "escalation_posture": _degraded_escalation_posture(),
            "witness_posture": _default_witness_posture("invalid"),
        }
    return {
        "audit_chain_ok": audit_ok,
        "budget_status": _eval_federated_budget_status(rig),
        "escalation_posture": _safe_escalation_posture(rig.rig_dir),
        "witness_posture": _safe_witness_posture(rig.rig_dir),
    }


def _load_press_inputs(
    rig: Any,
    *,
    include_posture: bool = True,
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]], list[dict[str, Any]], dict[str, Any]]:
    """Collect tasks, grouped events, friction entries, and audit status for press digests."""
    tasks = rig.list_tasks(status=None, parent_id=None, active_only=False)
    events_by_task: dict[str, list[dict[str, Any]]] = {}
    with rig.get_queue_conn() as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(task_events)").fetchall()}
        id_col = "event_id" if "event_id" in cols else ("id" if "id" in cols else "rowid")
        act_col = "actor" if "actor" in cols else ("agent" if "agent" in cols else "NULL")
        msg_col = "payload" if "payload" in cols else ("message" if "message" in cols else "NULL")
        ts_col = "created_at" if "created_at" in cols else ("timestamp" if "timestamp" in cols else "NULL")
        for row in conn.execute(
            f"SELECT task_id, event_type, {act_col} AS actor, {msg_col} AS payload, "
            f"{ts_col} AS created_at FROM task_events ORDER BY {id_col} ASC"
        ).fetchall():
            d = dict(row)
            events_by_task.setdefault(str(d.get("task_id") or ""), []).append(d)
    from stigmerig.db_helpers import _is_reparse_link, audit_read_cache
    from stigmerig.telemetry import _load_friction_jsonl_safe

    fpath = rig.rig_dir / "friction.jsonl"
    rig_cands = (getattr(rig, "_raw_rig_dir", None), getattr(rig, "_input_rig_dir", None), rig.rig_dir)
    rig_is_link = any(c is not None and _is_reparse_link(Path(c)) for c in rig_cands)
    friction = [] if (rig_is_link or _is_reparse_link(fpath)) else list(_load_friction_jsonl_safe(rig.rig_dir))
    with audit_read_cache():
        audit_ok, _ = rig.verify_audit_chain()
        telem = _build_press_posture_summary(rig, audit_ok, include_posture, rig_is_link)
    return tasks, events_by_task, friction, telem


def _latest_task_audit_hash(rig: Any, task_id: str) -> Optional[str]:
    """Fetch latest WORM audit entry_hash for a single task when present."""
    if not rig.audit_db_path.is_file():
        return None
    with rig.get_audit_conn() as conn:
        row = conn.execute("SELECT entry_hash FROM audit_log WHERE task_id = ? ORDER BY id DESC LIMIT 1", (task_id,)).fetchone()
    return str(row["entry_hash"]) if row else None


def _run_pushback_command(args: argparse.Namespace, rig: Any) -> int:
    from stigmerig.pushback import run_pushback_check

    res = run_pushback_check(rig.rig_dir, args.paths, new_subsystem=bool(args.new_subsystem), task_id=args.task)
    if args.json:
        print(json.dumps(res, indent=2))
        return 0
    trips = ", ".join(res["tripwires"]) or "none"
    print(f"PUSHBACK | triggered={res['triggered']} | tripwires={trips} | blast={res['blast_radius_count']} | next={res['recommended_action']}")
    return 0


def _map_federation_validation_error(exc: Exception) -> str:
    """Map ui_federation validation exceptions to stable skipped_repos reason codes."""
    if isinstance(exc, PermissionError):
        msg = str(exc).lower()
        if "sentinel" in msg:
            return "sentinel_blocked"
        if "symlink" in msg or "junction" in msg:
            return "symlink_or_junction_blocked"
        return "permission_blocked"
    if isinstance(exc, FileNotFoundError):
        return "uninitialized_rig"
    return "invalid_path"


def _validate_federated_rig_path(
    raw_rig: str,
    primary_rig: Optional[Path | str] = None,
) -> tuple[Optional[Path], Optional[str]]:
    """Enforce airgap, no-traversal, no-symlink, sentinel, and DB-existence checks before SQLite open."""
    from stigmerig.safe_io import has_sentinel_ancestor, is_reparse_or_junction
    from stigmerig.ui_federation import validate_federate_rig_dir

    cleaned = str(raw_rig or "").strip()
    if not cleaned:
        return None, "empty_path"
    raw_parts = [p.casefold() for p in cleaned.replace("\\", "/").split("/") if p]
    if ".." in raw_parts:
        return None, "path_traversal_blocked"
    if any(seg in ("restricted", "personal") for seg in raw_parts):
        return None, "airgap_blocked_segment"
    cand, abs_cand = Path(cleaned), Path(os.path.abspath(cleaned))
    for node in (cand, *cand.parents, abs_cand, *abs_cand.parents):
        if is_reparse_or_junction(node):
            return None, "symlink_or_junction_blocked"
    if has_sentinel_ancestor(cand):
        return None, "sentinel_blocked"
    if not cand.is_dir():
        return None, "rig_dir_missing"
    qdb, adb = cand / "queue.db", cand / "audit.db"
    if is_reparse_or_junction(qdb) or is_reparse_or_junction(adb):
        return None, "db_symlink_blocked"
    if not (qdb.is_file() and adb.is_file()):
        return None, "uninitialized_rig"
    try:
        return validate_federate_rig_dir(cand, allow_sentinel=False, primary_rig=primary_rig), None
    except (PermissionError, FileNotFoundError, ValueError) as exc:
        return None, _map_federation_validation_error(exc)


def _emit_press_output(
    payload_obj: Mapping[str, Any],
    args: argparse.Namespace,
    rig_dir: Path,
    write_output: Any,
) -> None:
    body = str(payload_obj["markdown"]) if args.format == "markdown" else json.dumps(payload_obj, indent=2)
    out_path = getattr(args, "output", None)
    if out_path is not None and write_output is not None:
        write_output(out_path, body if body.endswith("\n") else body + "\n", rig_dir)
        print(f"Wrote press digest to {out_path}")
    else:
        print(body)


def _eval_federated_budget_status(sub_rig: Any) -> str:
    import sqlite3
    from stigmerig.telemetry import TelemetryExporter

    try:
        res = TelemetryExporter(sub_rig).evaluate_budget_status()
        return str(res.get("status") or "unconfigured")
    except (sqlite3.DatabaseError, OSError, ValueError):
        return "error"


def _load_single_federated_digest(
    safe_path: Path,
    seen_repo_ids: set[str],
    *,
    allow_personal: bool = False,
) -> tuple[Optional[dict[str, Any]], Optional[tuple[str, dict[str, Any]]], Optional[str]]:
    from stigmerig.db import StigmeRigDB
    from stigmerig.policy import validate_rig_policy
    from stigmerig.press import build_front_page_digest
    from stigmerig.telemetry import _read_mcp_rbac_stats_dir
    from stigmerig.ui_actions import _safe_witness_posture

    sub_rig = StigmeRigDB(rig_dir=safe_path)
    repo_id = _read_press_repo_id(sub_rig.rig_dir)
    if repo_id in seen_repo_ids:
        return None, None, "duplicate_repo_id"
    seen_repo_ids.add(repo_id)
    tasks, events_by_task, friction, telem = _load_press_inputs(sub_rig, include_posture=False)
    pol = validate_rig_policy(safe_path)
    budget_status = _eval_federated_budget_status(sub_rig)
    rbac = _read_mcp_rbac_stats_dir(safe_path)
    wp = _safe_witness_posture(safe_path)
    telem_enriched = {**telem, "budget_status": budget_status, "escalation_posture": pol.get("escalation_posture"), "witness_posture": wp}
    digest = build_front_page_digest(
        tasks, events_by_task, friction, telem_enriched, repo_id=repo_id, allow_personal=allow_personal
    )
    digest["policy_status"] = str(pol.get("status") or "FAIL")
    digest["budget_status"] = budget_status
    digest["mcp_rbac_deny"] = int(rbac.get("deny") or 0)
    return digest, (repo_id, wp), None


def _normalize_federated_rigs(args: argparse.Namespace) -> list[str]:
    fed = [r for r in (getattr(args, "federate_rigs", None) or ()) if r != "__FLAG__"]
    extra = list(getattr(args, "extra_rigs", None) or ())
    return fed + extra


def _collect_federated_digests(
    raw_rigs: Sequence[str],
    primary_rig_dir: Path,
    out_path: Any,
    write_output: Any,
    allow_personal: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], dict[str, dict[str, Any]]]:
    import sqlite3

    digests: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    witness_postures: dict[str, dict[str, Any]] = {}
    seen_rigs: set[Path] = set()
    seen_repo_ids: set[str] = set()
    for raw_rig in raw_rigs:
        safe_path, err = _validate_federated_rig_path(raw_rig, primary_rig=primary_rig_dir)
        if err is not None or safe_path is None:
            skipped.append({"rig_dir": str(raw_rig), "reason": err or "invalid_path"})
            continue
        if safe_path in seen_rigs:
            skipped.append({"rig_dir": str(raw_rig), "reason": "duplicate_rig_dir"})
            continue
        seen_rigs.add(safe_path)
        if out_path is not None and write_output is not None:
            write_output(out_path, None, safe_path)
        try:
            digest, wp_item, dup_err = _load_single_federated_digest(
                safe_path, seen_repo_ids, allow_personal=allow_personal
            )
            if dup_err is not None or digest is None or wp_item is None:
                skipped.append({"rig_dir": str(raw_rig), "reason": dup_err or "invalid_digest"})
                continue
            witness_postures[wp_item[0]] = wp_item[1]
            digests.append(digest)
        except (OSError, ValueError, FileNotFoundError, sqlite3.DatabaseError) as exc:
            skipped.append({"rig_dir": str(raw_rig), "reason": type(exc).__name__})
    return digests, skipped, witness_postures


def _run_federated_press(args: argparse.Namespace, primary_rig_dir: Path, write_output: Any = None) -> int:
    from stigmerig.press import build_federated_press_digest, evaluate_federated_press_strict

    allow_personal = bool(getattr(args, "allow_personal", False))
    digests, skipped, witness_postures = _collect_federated_digests(
        _normalize_federated_rigs(args),
        primary_rig_dir,
        getattr(args, "output", None),
        write_output,
        allow_personal,
    )
    limit = getattr(args, "limit", None)
    fed = build_federated_press_digest(
        digests,
        limit=4 if limit is None else limit,
        skipped_repos=skipped,
        allow_personal=allow_personal,
    )
    if getattr(args, "snapshot", False):
        from stigmerig.press import build_federated_snapshot_v1, evaluate_federated_snapshot_exit_code

        snap = build_federated_snapshot_v1(fed, witness_postures=witness_postures)
        _emit_press_output(snap, args, primary_rig_dir, write_output)
        return evaluate_federated_snapshot_exit_code(snap, strict=bool(getattr(args, "strict", False)), min_repos=getattr(args, "min_repos", None))
    _emit_press_output(fed, args, primary_rig_dir, write_output)
    return evaluate_federated_press_strict(fed, strict=bool(getattr(args, "strict", False)))


def _run_press_command(args: argparse.Namespace, rig: Any, write_output: Any = None) -> int:
    from stigmerig.press import (
        apply_front_page_limit,
        build_front_page_digest,
        build_journal_digest,
        build_post_digest,
        compact_front_page_json,
    )

    raw_rigs = _normalize_federated_rigs(args)
    if bool(getattr(args, "federate_rigs", None)) or bool(raw_rigs):
        return _run_federated_press(args, rig.rig_dir, write_output=write_output)

    repo_id = _read_press_repo_id(rig.rig_dir)
    tasks, events_by_task, friction, telem = _load_press_inputs(rig, include_posture=(args.scope == "front_page"))
    by_id = {str(t.get("id") or ""): t for t in tasks}
    if args.scope == "front_page":
        allow_personal = bool(getattr(args, "allow_personal", False))
        raw_digest = build_front_page_digest(
            tasks, events_by_task, friction, telem, repo_id=repo_id, allow_personal=allow_personal
        )
        is_json = bool(getattr(args, "json", False)) or getattr(args, "format", "json") == "json"
        raw_limit = getattr(args, "limit", None)
        limit = 4 if raw_limit is None else raw_limit
        limited = apply_front_page_limit(raw_digest, limit)
        if is_json:
            digest = compact_front_page_json(
                limited,
                include_markdown=bool(getattr(args, "include_markdown", False)),
                include_posts=bool(getattr(args, "include_posts", False)),
            )
        else:
            digest = limited
    elif args.scope == "journal":
        if not args.id:
            raise ValueError("--id is required for --scope journal")
        if args.id not in by_id:
            raise KeyError(f"Epic '{args.id}' not found")
        children = [t for t in tasks if str(t.get("parent_id") or "") == args.id]
        digest = build_journal_digest(by_id[args.id], children, events_by_task, friction, repo_id=repo_id)
    else:
        if not args.id:
            raise ValueError("--id is required for --scope post")
        if args.id not in by_id:
            raise KeyError(f"Task '{args.id}' not found")
        digest = build_post_digest(by_id[args.id], events_by_task.get(args.id, ()), _latest_task_audit_hash(rig, args.id), repo_id=repo_id)
    _emit_press_output(digest, args, rig.rig_dir, write_output)
    return 0


def _run_escalation_read(args: argparse.Namespace, rig: Any) -> int:
    sub = args.subcommand
    if sub == "list":
        rows = rig.list_escalation_precedents(scope_glob=args.scope_glob, decision_class=args.decision_class, limit=args.limit)
        print(json.dumps({"schema_version": 1, "precedents": rows}, indent=2) if args.json else f"Precedents: {len(rows)}")
        return 0
    if sub == "export":
        out = rig.export_escalation_precedents(scope_glob=args.scope_glob, as_jsonl=bool(args.jsonl))
        if args.jsonl:
            if out:
                print(out.rstrip("\n"))
        else:
            print(json.dumps({"schema_version": 1, "precedents": out}, indent=2))
        return 0
    tags = tuple(t.strip() for t in str(args.tags or "").split(",") if t.strip())
    res = (
        rig.simulate_escalation_policy(args.scope, decision_class=args.decision_class, task_tags=tags, current_fan_in=args.fan_in)
        if sub == "simulate"
        else rig.check_escalation_requirement(args.scope, task_tags=tags, decision_class=args.decision_class, current_fan_in=args.fan_in)
    )
    print(json.dumps(res, indent=2) if args.json else f"ESCALATION | band={res['band']} | fan_in={res['current_fan_in']}")
    return 0


def _run_escalation_command(args: argparse.Namespace, rig: Any) -> int:
    if args.subcommand in ("list", "export", "check", "simulate"):
        return _run_escalation_read(args, rig)
    if args.subcommand == "resolve":
        res = rig.record_escalation_resolution(
            task_id=args.task,
            scope_glob=args.scope_glob,
            disposition=args.disposition,
            principal=args.principal,
            decision_class=args.decision_class,
            rationale=args.rationale,
            expires_days=args.expires_days,
            proposed_action=args.proposed_action,
        )
        print(json.dumps(res, indent=2) if args.json else f"Recorded resolution {res['id']} ({res['disposition']})")
        return 0
    res = rig.promote_escalation_scope(
        args.scope_glob,
        args.decision_class,
        args.principal,
        min_approvals=args.min_approvals,
        expires_days=args.expires_days,
        task_id=args.task,
        rationale=args.rationale,
    )
    print(json.dumps(res, indent=2) if args.json else f"Promoted={res.get('promoted')} | reason={res.get('reason', 'ok')}")
    return 0 if res.get("promoted") else 1


def _dispatch_stateful_extra(args: argparse.Namespace, rig: Any, helpers: Mapping[str, Any]) -> int:
    if args.command == "telemetry":
        if getattr(args, "subcommand", None) == "bundle":
            return _run_telemetry_bundle(args, rig, helpers["write_output"])
        return helpers["run_telemetry"](args, rig)
    if args.command == "refocus":
        return helpers["run_refocus"](args, rig)
    if args.command == "pushback":
        return _run_pushback_command(args, rig)
    if args.command == "press":
        return _run_press_command(args, rig, write_output=helpers["write_output"])
    if args.command == "escalation":
        return _run_escalation_command(args, rig)
    if args.command == "hook" and getattr(args, "subcommand", None) == "pre-tool":
        from stigmerig.hook_guard import run_hook_pretool_cli

        return run_hook_pretool_cli(args, rig)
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
        dry_run = not bool(getattr(args, "apply", False))
        payload = json.dumps(
            helpers["prune_worktrees"](
                rig,
                helpers["repo_root"],
                bool(getattr(args, "delete_branches", False)),
                dry_run,
            ),
            indent=2,
        )
        if args.output is not None:
            helpers["write_output"](args.output, payload + "\n", rig.rig_dir)
        print(payload)
        return 0
    if args.command == "task":
        return _run_task_command(args, rig, helpers)
    if args.command in ("audit", "board", "nist"):
        return _run_audit_or_board(args, rig, helpers["write_output"])
    return _dispatch_stateful_extra(args, rig, helpers)
