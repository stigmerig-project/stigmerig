"""Command-line interface for StigmeRig."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
from typing import TYPE_CHECKING, Any, Optional, Sequence

if TYPE_CHECKING:
    import argparse

TASK_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def StigmeRigDB(*args: Any, **kwargs: Any) -> Any:
    """Lazy constructor proxy preserving cli.StigmeRigDB monkeypatch compatibility."""
    from stigmerig.db import StigmeRigDB as _StigmeRigDB

    return _StigmeRigDB(*args, **kwargs)


from stigmerig.safe_io import atomic_write_text as _atomic_write_text, is_reparse_or_junction as _is_link

VALID_TASK_STATUSES = frozenset({"todo", "working", "review", "done", "blocked", "cancelled", "canceled", "archived"})


def _has_ctrl(text: str, *, allow_ws: bool = False) -> bool:
    return any(not c.isprintable() and (not allow_ws or c not in "\t\n\r") for c in text)


def _detect_git_touched_paths(rig_dir: Path, task_id: str) -> list[str]:
    """Delegate git touched-path detection to cli_dispatch."""
    from stigmerig.cli_dispatch import detect_git_touched_paths

    return detect_git_touched_paths(rig_dir, task_id)


def _detect_git_diff_metrics(rig_dir: Path, task_id: str) -> Optional[dict[str, int]]:
    """Delegate git diff metrics detection to cli_dispatch."""
    from stigmerig.cli_dispatch import detect_git_diff_metrics

    return detect_git_diff_metrics(rig_dir, task_id)


def _bad_part(part: str, *, out: bool = False) -> bool:
    s = part.rstrip(". ").lower()
    return s == ".git" or (out and (s in {".worktrees", ".env"} or s.startswith(".env.")))


def _validate_health_waiver_cli_args(args: argparse.Namespace) -> None:
    """Validate --health-waiver flags on task review and reject them on task done."""
    cmd, sub = getattr(args, "command", None), getattr(args, "subcommand", None)
    if cmd != "task" or sub not in ("done", "review"):
        return
    hw = getattr(args, "health_waiver", None)
    wr = getattr(args, "waiver_reason", None)
    wp = getattr(args, "waiver_payback", None)
    if hw is None and wr is None and wp is None:
        return
    if sub == "done" or getattr(args, "allow_self_approval", False):
        raise ValueError("Health waivers are forbidden on 'task done' or with --allow-self-approval")
    from stigmerig.db import build_health_waiver_request

    build_health_waiver_request(hw, wr, wp)


def _validate_task_done_and_list_cli_args(args: argparse.Namespace) -> None:
    """Validate task list status and task done anti-self-approval / waiver rules."""
    cmd, sub = getattr(args, "command", None), getattr(args, "subcommand", None)
    if cmd == "task" and sub == "list" and getattr(args, "status", None) is not None and args.status not in VALID_TASK_STATUSES and args.status != "waiting_human":
        raise ValueError(f"Invalid --status '{args.status}'; must be one of {sorted(VALID_TASK_STATUSES | {'waiting_human'})}")
    if cmd == "task" and sub == "done" and not getattr(args, "allow_self_approval", False):
        if getattr(args, "verifier", None) is None:
            raise ValueError("Independent --verifier is required unless --allow-self-approval is set")
        from stigmerig.db import _is_self_approval

        if _is_self_approval(getattr(args, "agent", None), args.verifier):
            raise ValueError(f"Self-approval forbidden: --verifier '{args.verifier}' matches --agent '{args.agent}'")
    _validate_health_waiver_cli_args(args)


_SCALAR_CLI_FIELDS: Tuple[str, ...] = (
    "title", "agent", "reason", "action", "status", "parent", "author", "archetype",
    "verifier", "session_id", "model", "output", "summary", "verification_cmd",
    "diffstat", "skills_dir", "closure_reason", "gate_receipt",
    "scope_glob", "decision_class", "disposition", "rationale", "principal",
    "proposed_action", "scope",
)
_CTRL_WS_FIELDS: frozenset[str] = frozenset({
    "title", "reason", "payload", "positive_fixture", "negative_fixture",
    "remediation", "forbidden", "summary", "verification_cmd", "diffstat", "rationale",
})


def _validate_cli_char_invariants(args: argparse.Namespace) -> None:
    """Reject NUL bytes and control characters across raw CLI string arguments."""
    for name, val in vars(args).items():
        for item in (val if isinstance(val, (list, tuple)) else (val,)):
            if isinstance(item, (str, os.PathLike)):
                s_item = str(os.fspath(item))
                if "\x00" in s_item:
                    raise ValueError(f"--{name.replace('_', '-')} must not contain embedded NUL bytes")
                if name not in ("id", "task", "parent") and _has_ctrl(s_item, allow_ws=name in _CTRL_WS_FIELDS):
                    raise ValueError(f"--{name.replace('_', '-')} must not contain control or non-printable Unicode characters")


def _validate_cli_numeric_and_scalar_fields(args: argparse.Namespace) -> None:
    """Validate ttl, priority, limit, max_skill_bytes, diffstat, tags, and non-empty scalars."""
    ttl = getattr(args, "ttl", None)
    if ttl is not None:
        import datetime

        if isinstance(ttl, bool) or ttl <= 0:
            raise ValueError("--ttl must be a positive integer (> 0)")
        try:
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=ttl)
        except OverflowError as exc:
            raise ValueError("--ttl exceeds maximum supported timestamp range") from exc
    priority = getattr(args, "priority", None)
    if priority is not None and (isinstance(priority, bool) or not isinstance(priority, int) or not (-(1 << 63) <= priority <= (1 << 63) - 1)):
        raise ValueError("--priority must be a 64-bit signed integer")
    for field in _SCALAR_CLI_FIELDS:
        val = getattr(args, field, None)
        if val is not None and not str(os.fspath(val) if isinstance(val, os.PathLike) else val).strip():
            raise ValueError(f"--{field.replace('_', '-')} must not be empty or whitespace")


def _validate_tags_and_escalation_args(args: argparse.Namespace) -> None:
    """Validate comma-separated --tags and numeric escalation policy bounds."""
    tags = getattr(args, "tags", None)
    if tags is not None and not (getattr(args, "command", None) == "escalation" and tags == ""):
        if any(not part.strip() for part in tags.split(",")):
            raise ValueError("--tags must not be empty or contain whitespace-only entries")
    bounds = (
        ("expires_days", 1, "positive integer (> 0)"),
        ("min_approvals", 1, "positive integer (> 0)"),
        ("fan_in", 0, "non-negative integer (>= 0)"),
        ("min_entries", 0, "non-negative integer (>= 0)"),
    )
    for name, min_val, label in bounds:
        val = getattr(args, name, None)
        if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val < min_val):
            raise ValueError(f"--{name.replace('_', '-')} must be a {label}")


def _validate_limit_arg(args: argparse.Namespace) -> None:
    limit_val = getattr(args, "limit", None)
    if limit_val is None:
        return
    is_bad_type = isinstance(limit_val, bool) or not isinstance(limit_val, int)
    is_zero_disallowed = limit_val == 0 and getattr(args, "command", None) != "press"
    if is_bad_type or limit_val < 0 or is_zero_disallowed:
        raise ValueError("--limit must be a positive integer (> 0)")
    if getattr(args, "command", None) == "refocus" and limit_val > 50:
        raise ValueError("--limit must be between 1 and 50")


def _validate_cli_limits_and_tags(args: argparse.Namespace) -> None:
    """Validate limit, max_skill_bytes, done diffstat, and comma-separated tags."""
    _validate_limit_arg(args)
    max_skill_bytes = getattr(args, "max_skill_bytes", None)
    if max_skill_bytes is not None and (isinstance(max_skill_bytes, bool) or not isinstance(max_skill_bytes, int) or max_skill_bytes <= 0):
        raise ValueError("--max-skill-bytes must be a positive integer (> 0)")
    if getattr(args, "command", None) == "task" and getattr(args, "subcommand", None) == "done":
        if getattr(args, "diffstat", None) is not None:
            from stigmerig.db import parse_diffstat_metrics

            parse_diffstat_metrics(args.diffstat)
    _validate_tags_and_escalation_args(args)


def _validate_note_string_list(notes: Any, flag: str, item_noun: str, max_len: int) -> None:
    """Validate a bounded list of single-line printable note or title strings."""
    if not isinstance(notes, (list, tuple)) or not notes:
        raise ValueError(f"--{flag} must be a non-empty list of {item_noun}s")
    if len(notes) > 10:
        raise ValueError(f"--{flag} supports at most 10 items per invocation")
    for item in notes:
        if not isinstance(item, str) or not item.strip() or _has_ctrl(item, allow_ws=False):
            raise ValueError(f"--{flag} {item_noun}s must be non-empty single-line printable strings")
        if len(item.strip()) > max_len:
            raise ValueError(f"--{flag} {item_noun}s must not exceed {max_len} characters")


def _validate_cli_note_lists(args: argparse.Namespace) -> None:
    """Validate --friction, --follow-up, and --tradeoff note lists."""
    if (friction_notes := getattr(args, "friction_notes", None)) is not None:
        _validate_note_string_list(friction_notes, "friction", "note", 500)
    if (follow_ups := getattr(args, "follow_ups", None)) is not None:
        _validate_note_string_list(follow_ups, "follow-up", "title", 240)
    if (tradeoffs := getattr(args, "tradeoffs", None)) is not None:
        _validate_note_string_list(tradeoffs, "tradeoff", "bullet", 240)
        if len(tradeoffs) > 3:
            raise ValueError("--tradeoff supports at most 3 items per invocation")


def _validate_cli_path_lists(args: argparse.Namespace) -> list[str]:
    """Validate raw --evidence and --touched path strings and return normalized evidence strings."""
    evidence = getattr(args, "evidence", None)
    ev_strs: list[str] = []
    if evidence is not None:
        items = [evidence] if isinstance(evidence, (str, os.PathLike)) else evidence
        if not isinstance(items, (list, tuple)) or not items or any(not isinstance(item, (str, os.PathLike)) or not str(os.fspath(item)).strip() for item in items):
            raise ValueError("--evidence must not be empty or whitespace")
        ev_strs = [str(os.fspath(item)) for item in items]
        if any(_has_ctrl(s) for s in ev_strs):
            raise ValueError("--evidence must not contain CR/LF, control, or ANSI escape characters")
    touched_paths = getattr(args, "touched_paths", None)
    if touched_paths is not None:
        if not isinstance(touched_paths, (list, tuple)) or not touched_paths or any(
            not isinstance(item, (str, os.PathLike)) or not str(os.fspath(item)).strip()
            for item in touched_paths
        ):
            raise ValueError("--touched must not be empty or whitespace")
        if any(_has_ctrl(str(os.fspath(item))) for item in touched_paths):
            raise ValueError("--touched must not contain control or non-printable Unicode characters")
    return ev_strs


def _validate_cli_task_ids(args: argparse.Namespace) -> None:
    """Validate --id, --task, and --parent identifier formats and non-self-parent."""
    for id_field in ("id", "task", "parent"):
        tid = getattr(args, id_field, None)
        if tid is not None and (not isinstance(tid, str) or _has_ctrl(tid) or not TASK_ID_PATTERN.fullmatch(tid)):
            raise ValueError(f"Invalid task_id '{tid}': must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$")
    if getattr(args, "parent", None) is not None and getattr(args, "parent", None) == getattr(args, "id", None):
        raise ValueError("--parent must not equal --id")


def _validate_cli_init_flags(args: argparse.Namespace) -> None:
    """Reject incompatible init CLI flag combinations."""
    check_flag = bool(getattr(args, "check", False))
    sync_flag = bool(getattr(args, "sync_icm", False))
    no_icm_flag = bool(getattr(args, "no_icm", False))
    dry_run_flag = bool(getattr(args, "dry_run", False))
    json_flag = bool(getattr(args, "json", False))
    if check_flag and sync_flag:
        raise ValueError("Cannot combine --check with --sync-icm")
    if no_icm_flag and (check_flag or sync_flag):
        raise ValueError("Cannot combine --no-icm with --check or --sync-icm")
    if dry_run_flag and sync_flag:
        raise ValueError("Cannot combine --dry-run with --sync-icm")
    if dry_run_flag and check_flag:
        raise ValueError("Cannot combine --dry-run with --check")
    if json_flag and not dry_run_flag:
        raise ValueError("--json requires --dry-run on init")


def _validate_audit_witness_flags(args: argparse.Namespace) -> None:
    """Validate conflicting and dependent flags on audit witness."""
    has_verify = bool(getattr(args, "verify_path", None))
    has_anchor = bool(getattr(args, "anchor_git_tag", None))
    has_sign = bool(getattr(args, "sign", False))
    if has_verify and (has_anchor or has_sign):
        raise ValueError("--verify cannot be combined with --anchor-git-tag or --sign")
    if has_sign and not has_anchor:
        raise ValueError("--sign requires --anchor-git-tag on audit witness")
    min_entries = getattr(args, "min_entries", None)
    if min_entries is None:
        return
    if isinstance(min_entries, bool) or not isinstance(min_entries, int) or min_entries < 0:
        raise ValueError("--min-entries must be a non-negative integer (>= 0)")
    if not has_verify:
        raise ValueError("--min-entries requires --verify on audit witness")


def _validate_cli_model_and_audit_flags(args: argparse.Namespace, cmd: Optional[str], sub: Optional[str]) -> None:
    """Validate STIGMERIG_MODEL fallback and audit log action/status delimiters."""
    if cmd == "task" and sub in ("done", "review", "approve") and getattr(args, "model", None) is None:
        if (env_m := os.environ.get("STIGMERIG_MODEL")) is not None and env_m != "" and (not env_m.strip() or _has_ctrl(env_m)):
            raise ValueError("STIGMERIG_MODEL must not be empty, whitespace, or contain control characters")
    if ":" in (getattr(args, "action", None) or "") or (cmd == "audit" and ":" in (getattr(args, "status", None) or "")):
        raise ValueError("audit log --action and --status must not contain ':'")


def _validate_audit_report_flags(args: argparse.Namespace) -> None:
    """Reject empty or whitespace-only --require-control entries on audit report."""
    reqs = getattr(args, "require_controls", None)
    if reqs is None:
        return
    for item in reqs:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("--require-control must not be empty or whitespace")


def _validate_press_flags(args: argparse.Namespace) -> None:
    """Reject --strict/--snapshot without --federate/--rig, invalid --min-repos, and --json with markdown."""
    is_federated = bool(getattr(args, "federate_rigs", None)) or bool(getattr(args, "extra_rigs", None))
    if getattr(args, "strict", False) and not is_federated:
        raise ValueError("--strict requires --federate on press")
    if getattr(args, "snapshot", False) and not is_federated:
        raise ValueError("--snapshot requires --federate on press")
    min_repos = getattr(args, "min_repos", None)
    if min_repos is not None:
        if not getattr(args, "snapshot", False) or not getattr(args, "strict", False):
            raise ValueError("--min-repos requires --snapshot and --strict on press")
        if isinstance(min_repos, bool) or not isinstance(min_repos, int) or min_repos < 1:
            raise ValueError("--min-repos must be a positive integer")
    if getattr(args, "json", False) and getattr(args, "format", "json") == "markdown":
        raise ValueError("--json cannot be combined with --format markdown")


def _validate_telemetry_bundle_flags(args: argparse.Namespace) -> None:
    """Reject --min-entries without --verify-bundle or --verify-manifest on telemetry bundle."""
    min_entries = getattr(args, "min_entries", None)
    if min_entries is None:
        return
    if isinstance(min_entries, bool) or not isinstance(min_entries, int) or min_entries < 0:
        raise ValueError("--min-entries must be a non-negative integer (>= 0)")
    if getattr(args, "verify_bundle", None) is None and getattr(args, "verify_manifest", None) is None:
        raise ValueError("--min-entries requires --verify-bundle or --verify-manifest")


def _validate_cli_command_flags(args: argparse.Namespace) -> None:
    """Validate task IDs, init flag combinations, STIGMERIG_MODEL, and audit log fields."""
    _validate_cli_task_ids(args)
    cmd, sub = getattr(args, "command", None), getattr(args, "subcommand", None)
    if cmd == "init":
        _validate_cli_init_flags(args)
    elif cmd == "audit" and sub == "witness":
        _validate_audit_witness_flags(args)
    elif cmd == "audit" and sub == "report":
        _validate_audit_report_flags(args)
    elif cmd == "press":
        _validate_press_flags(args)
    elif cmd == "telemetry" and sub == "bundle":
        _validate_telemetry_bundle_flags(args)
    _validate_cli_model_and_audit_flags(args, cmd, sub)


def _collect_cli_dir_checks(args: argparse.Namespace) -> list[tuple[str, Any]]:
    """Collect active rig/path/env directory inputs and enforce basic non-empty charset rules."""
    dir_checks = [(f"--{f.replace('_', '-')}", getattr(args, f, None)) for f in ("rig_dir", "path")]
    env_root = os.environ.get("STIGMERIG_ROOT") if dir_checks[0][1] is None and dir_checks[1][1] is None else None
    if env_root is not None:
        dir_checks.append(("STIGMERIG_ROOT", env_root))
    for flag, raw_dir in dir_checks:
        if raw_dir is not None and (not (raw_str := str(os.fspath(raw_dir))).strip() or _has_ctrl(raw_str)):
            raise ValueError(f"{flag} must not be empty, whitespace, or contain control characters")
    if dir_checks[0][1] is None and dir_checks[1][1] is None and env_root is None:
        cwd_rig = str(Path.cwd() / ".stigmerig")
        if not cwd_rig.strip() or _has_ctrl(cwd_rig):
            raise ValueError(".stigmerig must not be empty, whitespace, or contain control characters")
        dir_checks.append((".stigmerig", cwd_rig))
    return dir_checks


def _validate_single_cli_dir(flag: str, raw_dir: Any) -> Path:
    """Resolve one directory target and reject .git or non-directory traversals."""
    raw_str = str(os.fspath(raw_dir))
    dir_path, abs_dir = Path(raw_str), Path(os.path.abspath(raw_str))
    res_dir, anc_res = dir_path.resolve(), tuple(a.resolve() for a in dir_path.parents)
    if any(_bad_part(p, out=True) for c in (dir_path, abs_dir, res_dir, *anc_res) for p in c.parts):
        raise ValueError(f"{flag} '{dir_path}' must not target or traverse inside '.git', '.worktrees', or '.env'")
    if any((a.exists() or _is_link(a)) and not a.is_dir() for a in (dir_path, *dir_path.parents, abs_dir, *abs_dir.parents, res_dir, *res_dir.parents)):
        raise ValueError(f"{flag} '{dir_path}' targets or traverses an existing non-directory file")
    return res_dir


def _resolve_and_check_cli_dirs(args: argparse.Namespace) -> Path:
    """Resolve rig/path directories and reject .git or non-directory traversals."""
    res_dir: Optional[Path] = None
    for flag, raw_dir in _collect_cli_dir_checks(args):
        if raw_dir is not None:
            res_dir = _validate_single_cli_dir(flag, raw_dir)
    assert res_dir is not None
    return res_dir


def _collect_resolved_ancestors(cand: Path, ws_ancs: set[Path]) -> list[Path]:
    """Resolve non-workspace ancestor directories of an evidence candidate."""
    anc_res: list[Path] = []
    for anc in cand.parents:
        if anc in ws_ancs:
            continue
        resolved = anc.resolve()
        if ".." not in anc.parts and resolved in ws_ancs:
            continue
        anc_res.append(resolved)
    return anc_res


def _check_evidence_target_scope(
    raw_ev: str,
    ev_p: Path,
    ev_res: Path,
    anc_res: list[Path],
    res_dir: Path,
    ws_root: Path,
) -> str:
    """Verify resolved evidence path stays inside workspace and outside denied locations."""
    if ev_res == ws_root or not ev_res.is_relative_to(ws_root) or (".." in ev_p.parts and any(not r.is_relative_to(ws_root) for r in anc_res)):
        raise ValueError(f"--evidence path '{raw_ev}' escapes workspace root '{ws_root}'")
    sub_ancs = [r for r in anc_res if r != ws_root and r.is_relative_to(ws_root)]
    if ev_res.is_relative_to(res_dir) or any(a.is_relative_to(res_dir) for a in sub_ancs):
        raise ValueError(f"--evidence path '{raw_ev}' must not target active rig '{res_dir}'")
    rel_parts = (*(p for c in (ev_res, *sub_ancs) for p in c.relative_to(ws_root).parts), *(() if ev_p.is_absolute() else ev_p.parts))
    if any(_bad_part(p, out=True) or (s := p.rstrip(". ").lower()) == ".stigmerig" or s.startswith(".env") for p in rel_parts) or ev_res.name.lower().startswith(("queue.db", "audit.db")):
        raise ValueError(f"--evidence path '{raw_ev}' targets denied path ('.git', '.worktrees', '.env*', or rig state)")
    return os.path.normcase(str(ev_res))


def _validate_cli_evidence_paths(ev_strs: list[str], res_dir: Path) -> None:
    """Validate --evidence paths stay inside workspace root and outside denied/rig dirs."""
    if not ev_strs:
        return
    ws_root, ev_keys = res_dir.parent, []
    ws_ancs = {ws_root, *ws_root.parents}
    for raw_ev in ev_strs:
        ev_p = Path(raw_ev)
        cand = ev_p if ev_p.is_absolute() else ws_root / ev_p
        abs_cand = Path(os.path.abspath(str(cand)))
        if _is_link(cand) or _is_link(abs_cand) or any(_is_link(a) for a in (*cand.parents, *abs_cand.parents) if a not in ws_ancs):
            raise ValueError(f"--evidence path '{raw_ev}' must not be or traverse a symlink or junction")
        anc_res = _collect_resolved_ancestors(cand, ws_ancs)
        ev_keys.append(_check_evidence_target_scope(raw_ev, ev_p, cand.resolve(), anc_res, res_dir, ws_root))
    if len(set(ev_keys)) != len(ev_keys):
        raise ValueError("Duplicate --evidence paths resolving to the same target are not allowed")


def _validate_cli_args(args: argparse.Namespace) -> None:
    """Validate CLI flag invariants before filesystem or database access."""
    _validate_cli_char_invariants(args)
    _validate_cli_numeric_and_scalar_fields(args)
    _validate_cli_limits_and_tags(args)
    _validate_cli_note_lists(args)
    ev_strs = _validate_cli_path_lists(args)
    _validate_cli_command_flags(args)
    _validate_task_done_and_list_cli_args(args)
    res_dir = _resolve_and_check_cli_dirs(args)
    _validate_cli_evidence_paths(ev_strs, res_dir)
    if (raw_gr := getattr(args, "gate_receipt", None)) is not None and raw_gr != "auto":
        from stigmerig.cli_dispatch import validate_gate_receipt_path

        validate_gate_receipt_path(raw_gr, res_dir)
    if getattr(args, "command", None) == "pushback" and getattr(args, "paths", None) is not None:
        for item in args.paths:
            if not str(item).strip() or any(_bad_part(part, out=True) for part in Path(str(item)).parts):
                raise ValueError(f"--paths '{item}' must not be blank or target protected directories")
    if getattr(args, "output", None) is not None:
        _write_output(args.output, None, res_dir)
    if getattr(args, "command", None) == "traps":
        from stigmerig.traps_cli import validate_traps_cli_args

        validate_traps_cli_args(args, res_dir)


def _write_output(raw_path: str | os.PathLike[str], content: Optional[str] = None, rig_dir: Optional[Path | str] = None) -> None:
    """Write CLI output to target file, creating missing parents and rejecting directories."""
    raw_str = str(os.fspath(raw_path))
    if not raw_str.strip() or _has_ctrl(raw_str):
        raise ValueError("--output path must not be empty, whitespace, or contain control or ANSI escape characters")
    target, abs_target = Path(raw_str), Path(os.path.abspath(raw_str))
    if _is_link(target) or _is_link(abs_target):
        raise ValueError(f"Output path '{target}' must not be a symlink or junction")
    resolved, parent_resolved = target.resolve(), target.parent.resolve()
    if any(_bad_part(p, out=True) for c in (target, abs_target, resolved, parent_resolved, *(a.resolve() for a in target.parents)) for p in c.parts):
        raise ValueError(f"Output path '{target}' must not target '.git', '.worktrees', or '.env' paths")
    if rig_dir is not None:
        rig_resolved = Path(rig_dir).resolve()
        if resolved.is_relative_to(rig_resolved) or parent_resolved.is_relative_to(rig_resolved):
            raise ValueError(f"Output path '{target}' must not reside inside active rig '{rig_resolved}'")
    if target.exists() and target.is_dir():
        raise IsADirectoryError(f"Output path '{target}' is an existing directory")
    if any((a.exists() or _is_link(a)) and not a.is_dir() for a in (*target.parents, *abs_target.parents, *resolved.parents)):
        raise ValueError(f"Output path '{target}' traverses an existing non-directory file")
    if content is not None:
        _atomic_write_text(target, content)


def _is_owned_worktree_admin(adm: Path, wt: Path, is_link_fn: Any) -> bool:
    """Return True if gitdir admin folder belongs to worktree path wt."""
    if not (adm.exists() or is_link_fn(adm)):
        return False
    gf = adm / "gitdir"
    if not (gf.exists() or is_link_fn(gf)):
        return True
    try:
        raw = gf.read_text(encoding="utf-8", errors="replace").strip() if gf.is_file() and not is_link_fn(gf) else ""
        return bool(raw) and os.path.normcase(str((adm / raw).resolve())) == os.path.normcase(str((wt / ".git").resolve()))
    except (OSError, ValueError):
        return False


def _parse_worktree_porcelain(porcelain: str) -> list[tuple[str, Path, str, bool, bool]]:
    """Parse `git worktree list --porcelain` blocks into normalized rows."""
    return [
        (
            os.path.normcase(str((p := Path(lns[0][9:])).resolve())),
            p,
            next((ln[7:] for ln in lns[1:] if ln.startswith("branch ")), ""),
            any(ln == "locked" or ln.startswith("locked ") for ln in lns[1:]),
            any(ln == "prunable" or ln.startswith("prunable ") for ln in lns[1:]),
        )
        for blk in porcelain.replace("\r\n", "\n").strip().split("\n\n")
        if (lns := [ln for ln in blk.splitlines() if ln]) and lns[0].startswith("worktree ")
    ]


def _collect_task_worktree_gitdirs(wt_path: Path, adm_gd: Path, own_adm: bool) -> list[Path]:
    """Return unique gitdir paths associated with a worktree candidate."""
    from stigmerig.wave import _git_dir, _is_reparse_link

    gds: list[Path] = [adm_gd] if own_adm else []
    git_entry = wt_path / ".git"
    if wt_path.is_dir() and not _is_reparse_link(wt_path) and not _is_reparse_link(git_entry) and git_entry.exists():
        gd = _git_dir(wt_path)
        if gd not in gds:
            gds.append(gd)
    return gds


def _is_worktree_locked_or_busy(wt_key: str, locked_keys: set[str], gds: list[Path]) -> bool:
    """Return True if a worktree candidate is locked or has an in-progress git operation."""
    from stigmerig.wave import _in_progress_git_op, _is_reparse_link

    if wt_key in locked_keys:
        return True
    return any((gd / "locked").exists() or _is_reparse_link(gd / "locked") or _in_progress_git_op(gd) for gd in gds)


def _collect_prune_candidates(
    tasks: Sequence[Mapping[str, Any]],
    mgr: Any,
    gd_wts: Path,
    wt_rows: list[tuple[str, Path, str, bool, bool]],
) -> tuple[list[tuple[str, str, Path, bool]], set[str]]:
    """Collect terminal task worktree candidates safe to prune."""
    from stigmerig.wave import TERMINAL_STATUSES, _is_reparse_link

    protected = {tid.strip().upper() for t in tasks if isinstance(tid := t.get("id"), str) and t.get("status") not in TERMINAL_STATUSES}
    wt_keys, locked_keys = {k for k, *_ in wt_rows}, {k for k, _, _, lck, _ in wt_rows if lck}
    term_ids = dict.fromkeys(
        tid for t in tasks
        if isinstance(tid := t.get("id"), str) and TASK_ID_PATTERN.fullmatch(tid) and t.get("status") in TERMINAL_STATUSES and tid.upper() not in protected
    )
    candidates: list[tuple[str, str, Path, bool]] = []
    pruned_keys: set[str] = set()
    for tid in term_ids:
        clean_id, wt_path = mgr._resolve_worktree_target(tid)
        wt_key, adm_gd = os.path.normcase(str(wt_path)), gd_wts / clean_id
        own_adm = _is_owned_worktree_admin(adm_gd, wt_path, _is_reparse_link)
        gds = _collect_task_worktree_gitdirs(wt_path, adm_gd, own_adm)
        if _is_worktree_locked_or_busy(wt_key, locked_keys, gds):
            continue
        has_wt = wt_path.exists() or _is_reparse_link(wt_path) or own_adm or wt_key in wt_keys
        if has_wt:
            pruned_keys.add(wt_key)
        candidates.append((tid, clean_id, wt_path, has_wt))
    return candidates, pruned_keys


def _collect_active_worktree_refs(
    mgr: Any,
    wt_rows: list[tuple[str, Path, str, bool, bool]],
    pruned_keys: set[str],
) -> set[str]:
    """Return branch refs currently checked out or rebased in remaining worktrees."""
    from stigmerig.wave import _git_dir, _is_reparse_link, _symbolic_head

    active_refs = {_symbolic_head(mgr.repo_root)} - {""}
    for k, p, br, lck, prn in wt_rows:
        if k not in pruned_keys and (not prn or lck):
            if br:
                active_refs.add(br)
            if p.is_dir() and not _is_reparse_link(p) and not _is_reparse_link(p / ".git") and (p / ".git").exists():
                wgd = _git_dir(p)
                active_refs.update(r for s in ("rebase-merge", "rebase-apply") if (hn := wgd / s / "head-name").is_file() and (r := hn.read_text(encoding="utf-8").strip()))
    return active_refs


def _remove_pruned_worktree(mgr: Any, gd_wts: Path, tid: str, clean_id: str, wt_path: Path) -> bool:
    """Remove a single worktree and report True when directory and admin dir are gone."""
    from stigmerig.wave import _is_reparse_link

    mgr.remove_worktree(tid, delete_branch=False)
    return not wt_path.exists() and not _is_reparse_link(wt_path) and not _is_owned_worktree_admin(gd_wts / clean_id, wt_path, _is_reparse_link)


def _delete_unreferenced_branches(mgr: Any, cand_brs: list[str], deleted_brs: list[str]) -> None:
    """Force-delete candidate task branches and record verified deletions."""
    import subprocess

    for branch in cand_brs:
        subprocess.run(["git", "branch", "-D", branch], cwd=str(mgr.repo_root), capture_output=True, text=True)
        still_exists = subprocess.run(["git", "show-ref", "--verify", "--quiet", f"refs/heads/{branch}"], cwd=str(mgr.repo_root), capture_output=True).returncode == 0
        if not still_exists and branch not in deleted_brs:
            deleted_brs.append(branch)


def _execute_prune_plan(
    mgr: Any,
    gd_wts: Path,
    plan: list[tuple[str, str, Path, bool, list[str]]],
    dry_run: bool,
) -> tuple[list[str], list[str]]:
    """Remove candidate worktrees and delete unreferenced task branches unless dry_run."""
    from stigmerig.wave import _is_reparse_link, _run_checked

    removed_wts: list[str] = []
    deleted_brs: list[str] = []
    if dry_run:
        for _, clean_id, _, has_wt, cand_brs in plan:
            if has_wt and clean_id not in removed_wts:
                removed_wts.append(clean_id)
            deleted_brs.extend(b for b in cand_brs if b not in deleted_brs)
        return removed_wts, deleted_brs
    for tid, clean_id, wt_path, has_wt, _ in plan:
        if has_wt and _remove_pruned_worktree(mgr, gd_wts, tid, clean_id, wt_path) and clean_id not in removed_wts:
            removed_wts.append(clean_id)
    _run_checked(["git", "worktree", "prune"], cwd=str(mgr.repo_root))
    for _, clean_id, wt_path, _, cand_brs in plan:
        wt_gone = not wt_path.exists() and not _is_reparse_link(wt_path) and not _is_owned_worktree_admin(gd_wts / clean_id, wt_path, _is_reparse_link)
        if cand_brs and wt_gone:
            _delete_unreferenced_branches(mgr, cand_brs, deleted_brs)
    return removed_wts, deleted_brs


def _apply_clean_orphan_prune(
    repo_root: Path,
    item: dict[str, Any],
    removed_wts: list[str],
    quarantined: list[dict[str, Any]],
) -> bool:
    """Attempt non-forced removal of one verified clean orphan worktree."""
    from stigmerig.gitops import prune_clean_orphan_worktree

    tid = str(item.get("task_id") or "")
    res = prune_clean_orphan_worktree(repo_root, item["path"], dry_run=False)
    status = res.get("status")
    if status == "REMOVED":
        if tid and tid not in removed_wts:
            removed_wts.append(tid)
        return True
    if status == "DIRTY_ORPHAN_HOLD":
        quarantined.append({**item, "reason": "DIRTY_ORPHAN_HOLD"})
        return True
    if status == "BLOCKED":
        quarantined.append({**item, "reason": "LIVE_PID_HOLD"})
        return True
    return False


def _reconcile_orphan_worktrees_in_prune(
    mgr: Any,
    tasks: Sequence[Mapping[str, Any]],
    candidates: list[tuple[str, str, Path, bool]],
    dry_run: bool,
    removed_wts: list[str],
) -> tuple[bool, list[dict[str, Any]], list[dict[str, Any]]]:
    """Classify and safely prune clean orphan worktrees without force flags or branch deletion."""
    from stigmerig.gitops import classify_orphan_worktrees
    from stigmerig.wave import TERMINAL_STATUSES

    known_ids = {
        tid.strip()
        for t in tasks
        if isinstance(tid := t.get("id"), str) and tid.strip() and t.get("status") not in TERMINAL_STATUSES
    }
    known_ids.update(clean_id for _, clean_id, _, _ in candidates)
    orphans = classify_orphan_worktrees(mgr.repo_root, active_task_ids=known_ids, worktrees_dir=mgr.worktrees_dir)
    quarantined: list[dict[str, Any]] = []
    ok = True
    for item in orphans:
        cls = str(item.get("classification") or "")
        tid = str(item.get("task_id") or "")
        if cls == "dirty_orphan":
            quarantined.append({**item, "reason": "DIRTY_ORPHAN_HOLD"})
        elif cls == "live_pid":
            quarantined.append({**item, "reason": "LIVE_PID_HOLD"})
        elif dry_run:
            if tid and tid not in removed_wts:
                removed_wts.append(tid)
        elif not _apply_clean_orphan_prune(mgr.repo_root, item, removed_wts, quarantined):
            ok = False
    return ok, orphans, quarantined


def _prune_worktrees(
    rig: Any, repo_root: Path, delete_branches: bool = False, dry_run: bool = True, wt_mgr: Optional[Any] = None
) -> dict[str, object]:
    from stigmerig.wave import WorktreeManager, _git_dir, _is_reparse_link, _run_checked

    mgr = wt_mgr if wt_mgr is not None else WorktreeManager(repo_root=repo_root)
    with mgr._lock:
        if _is_reparse_link(mgr.worktrees_dir):
            raise ValueError(f"Worktrees directory '{mgr.worktrees_dir}' must not be a symlink or junction")
        tasks, gd_wts = rig.list_tasks(), _git_dir(mgr.repo_root) / "worktrees"
        porcelain = _run_checked(["git", "worktree", "list", "--porcelain"], cwd=str(mgr.repo_root)).stdout
        wt_rows = _parse_worktree_porcelain(porcelain)
        candidates, pruned_keys = _collect_prune_candidates(tasks, mgr, gd_wts, wt_rows)
        active_refs = _collect_active_worktree_refs(mgr, wt_rows, pruned_keys)
        branches = set(_run_checked(["git", "for-each-ref", "--format=%(refname:short)", "refs/heads/task/"], cwd=str(mgr.repo_root)).stdout.splitlines()) if delete_branches else set()
        plan = [(tid, clean_id, wt_path, has_wt, [b for b in dict.fromkeys((f"task/{clean_id}", f"task/{tid}")) if b in branches and f"refs/heads/{b}" not in active_refs]) for tid, clean_id, wt_path, has_wt in candidates]
        removed_wts, deleted_brs = _execute_prune_plan(mgr, gd_wts, plan, dry_run)
        ok, orphan_wts, quarantined = _reconcile_orphan_worktrees_in_prune(mgr, tasks, candidates, dry_run, removed_wts)
        return {
            "ok": ok,
            "dry_run": bool(dry_run),
            "repo_root": str(mgr.repo_root),
            "removed_worktrees": removed_wts,
            "deleted_branches": deleted_brs,
            "orphan_worktrees": orphan_wts,
            "quarantined": quarantined,
        }


def _add_flags(p: Any, specs: Sequence[tuple[Any, ...]]) -> Any:
    for item in specs:
        flags, opts = (item[0] if isinstance(item[0], tuple) else (item[0],)), item[1]
        p.add_argument(*flags, **opts)
    return p


def _add_telemetry_parser(subparsers: Any) -> None:
    """Register telemetry sequence, metrics, bands, friction, budget, otel, rbac, and bundle parsers."""
    tsub = subparsers.add_parser("telemetry", help="Export telemetry and sequence diagrams").add_subparsers(dest="subcommand", required=True)
    _add_flags(tsub.add_parser("sequence", help="Generate Mermaid sequence diagram"), (
        ("--task", {"default": None, "help": "Filter sequence by task ID"}), ("--output", {"default": None, "help": "Output file path (prints to stdout if omitted)"}),
    ))
    _add_flags(tsub.add_parser("metrics", help="Generate task duration metrics markdown or JSON"), (
        ("--output", {"default": None, "help": "Output file path"}),
        ("--raw", {"action": "store_true", "default": False, "help": "Emit full per-task duration table instead of L1 summary"}),
        ("--include-durations", {"action": "store_true", "default": False, "help": "Include raw per-task durations list in JSON output"}),
        ("--json", {"action": "store_true", "help": "Emit structured JSON metrics instead of markdown"}),
    ))
    _add_flags(tsub.add_parser("bands", help="Evaluate Western Electric statistical control bands"), (
        ("--output", {"default": None, "help": "Output file path"}), ("--json", {"action": "store_true", "help": "Emit structured JSON control bands instead of markdown"}),
    ))
    _add_flags(tsub.add_parser("friction", help="Export or archive post-ship agent friction notes"), (
        ("--limit", {"type": int, "default": 100, "help": "Maximum recent active entries to display (default: 100)"}),
        ("--archive", {"action": "store_true", "help": "Rotate active entries to friction.archived.jsonl after export"}),
        ("--output", {"default": None, "help": "Output file path"}), ("--json", {"action": "store_true", "help": "Emit structured JSON friction report instead of markdown"}),
    ))
    _add_flags(tsub.add_parser("budget", help="Evaluate recorded token and USD spend against rig.json budgets"), (
        ("--json", {"action": "store_true", "help": "Emit structured JSON budget verdict"}),
        ("--strict", {"action": "store_true", "default": False, "help": "Exit 1 on budget warning (downgrade) while preserving exit 2 on halt"}),
    ))
    _add_flags(tsub.add_parser("otel", help="Export OTLP-compatible GenAI semantic spans from task_usage"), (
        ("--output", {"default": None, "help": "Output file path (prints JSON to stdout if omitted)"}),
        ("--include-governance", {"action": "store_true", "default": False, "help": "Include stigmerig.mcp_rbac and stigmerig.audit_chain summary spans"}),
    ))
    _add_flags(tsub.add_parser("rbac", help="Display read-only aggregate MCP RBAC allow/deny counters"), (
        ("--json", {"action": "store_true", "help": "Emit structured JSON RBAC telemetry summary"}),
        ("--strict", {"action": "store_true", "default": False, "help": "Exit 1 when deny > 0 (for CI gates)"}),
    ))
    _add_flags(tsub.add_parser("bundle", help="Export strictly redacted read-only governance evidence bundle"), (
        ("--output", {"default": None, "help": "Output file path (prints JSON to stdout if omitted)"}),
        ("--manifest", {"action": "store_true", "default": False, "help": "Emit compact deterministic integrity manifest instead of full bundle"}),
        ("--verify-manifest", {"default": None, "dest": "verify_manifest", "help": "Verify a governance bundle manifest JSON file against live rig state"}),
        ("--verify-bundle", {"default": None, "dest": "verify_bundle", "help": "Verify embedded content_sha256 of a saved governance bundle JSON file offline"}),
        ("--min-entries", {"type": int, "default": None, "dest": "min_entries", "help": "Fail closed if audit entries are below this floor (requires --verify-bundle or --verify-manifest)"}),
        ("--json", {"action": "store_true", "help": "Emit structured JSON governance bundle (default)"}),
    ))


def _add_init_parser(subparsers: Any) -> None:
    """Register `stigmerig init` subparser and optional L0 budget arguments."""
    _add_flags(subparsers.add_parser("init", help="Initialize coordination state directory"), (
        ("--path", {"type": str, "default": None, "help": "Custom directory path to initialize"}),
        ("--no-icm", {"action": "store_true", "help": "Skip ICM scaffolding (AGENTS.md, CONTEXT.md, rig.json)"}),
        ("--check", {"action": "store_true", "help": "Verify ICM directive digests without modifying state"}),
        ("--sync-icm", {"action": "store_true", "help": "Synchronize bounded ICM directive block"}),
        ("--max-lines", {"type": int, "default": None, "help": "Optional AGENTS.md max line budget when combined with --check"}),
        ("--max-tokens", {"type": int, "default": None, "help": "Optional AGENTS.md max composite token budget when combined with --check"}),
        ("--skills-dir", {"type": str, "default": None, "help": "Optional skills directory to check when combined with --check"}),
        ("--max-skill-bytes", {"type": int, "default": None, "help": "Optional max SKILL.md byte budget when combined with --check"}),
        ("--profile", {"choices": ("solo", "team", "enterprise"), "default": None, "help": "Optional progressive rig.json profile (idempotent merge)"}),
        ("--dry-run", {"action": "store_true", "default": False, "help": "Preview initialization and profile graduation without writing to disk"}),
        ("--json", {"action": "store_true", "default": False, "help": "Emit structured JSON preview (requires --dry-run)"}),
    ))


def _add_extension_parsers(subparsers: Any) -> None:
    """Register telemetry, worktree, traps, health, secrets, gitops, plan, guide, and install subparsers."""
    from stigmerig.cli_dispatch import register_extra_subcommands
    from stigmerig.gitops import add_gitops_parsers
    from stigmerig.guide import add_guide_parser
    from stigmerig.health import add_health_parser
    from stigmerig.leaks import add_secrets_parser
    from stigmerig.plan import add_plan_parser
    from stigmerig.skills_installer import add_install_parser
    from stigmerig.traps_cli import add_traps_parser
    from stigmerig.ui_lifecycle import add_ui_parser

    _add_telemetry_parser(subparsers)
    wt_sub = subparsers.add_parser("worktree", help="Manage isolated git worktrees").add_subparsers(dest="subcommand", required=True)
    p_wprune = wt_sub.add_parser("prune", help="Prune stale metadata and terminal task worktrees")
    p_wprune.add_argument("--delete-branches", action="store_true", help="Delete task/<ID> branches for terminal tasks")
    wprune_mode = p_wprune.add_mutually_exclusive_group()
    wprune_mode.add_argument("--dry-run", action="store_true", help="Preview prunable worktrees and branches without deleting (default)")
    wprune_mode.add_argument("--apply", action="store_true", help="Remove prunable worktrees and optional branches instead of previewing")
    p_wprune.add_argument("--json", action="store_true", help="Emit JSON output")
    p_wprune.add_argument("--output", default=None, help="Output file path for JSON prune report")
    add_traps_parser(subparsers)
    add_health_parser(subparsers)
    add_secrets_parser(subparsers)
    add_gitops_parsers(subparsers, wt_sub)
    add_plan_parser(subparsers)
    add_guide_parser(subparsers)
    add_install_parser(subparsers)
    add_ui_parser(subparsers)
    p_refocus = subparsers.add_parser("refocus", help="Print a compact post-compaction intent anchor")
    p_refocus.add_argument("--limit", type=int, default=5, help="Maximum active tasks to list (1-50, default 5)")
    p_refocus.add_argument("--team", default=None, help="Optional team namespace filter")
    p_refocus.add_argument("--no-git", action="store_true", default=False, dest="no_git", help="Skip git status probe for sub-150ms refocus")
    p_refocus.add_argument("--task", default=None, help="Emit a compact read-only refocus packet for one task ID")
    p_refocus.add_argument("--allow-personal", action="store_true", default=False, dest="allow_personal", help="Permit refocus on personal-queue tasks")
    p_refocus.add_argument("--json", action="store_true", default=False, help="Emit structured JSON refocus payload")
    p_doc = _add_doctor_parser(subparsers)
    _ = p_doc
    p_mcp = subparsers.add_parser("mcp", help="Run native stdio MCP server")
    p_mcp.add_argument("--root", default=".", help="Containment root directory (default: .)")
    p_mcp.add_argument("--allow-rig", action="append", default=None, help="Repeatable allowed relative rig_dir")
    p_mcp.add_argument("--timeout", type=int, default=30, help="Default subprocess timeout in seconds")
    p_mcp.add_argument("--surface", choices=("full", "compact"), default="full", help="Tool exposure surface (full or compact 4-router)")
    register_extra_subcommands(subparsers)


def _add_task_receipt_flags(parser: Any, *, include_summary: bool = True) -> None:
    """Attach optional ClosureReceipt flags (--summary, --tradeoff, --closure-reason, --gate-receipt)."""
    from stigmerig.rules import CLOSURE_REASONS

    if include_summary:
        parser.add_argument("--summary", default=None, help="Summary of changes and rationale")
    parser.add_argument("--tradeoff", action="append", default=None, dest="tradeoffs", help="Repeatable tradeoff bullet (max 3)")
    parser.add_argument("--closure-reason", default=None, choices=CLOSURE_REASONS, help="Explicit closure rationale")
    parser.add_argument("--gate-receipt", default=None, help="Gate receipt mode ('auto') or repo-contained JSON path")


def _add_usage_flags(parser: Any) -> None:
    """Attach optional provider-agnostic token, cost, and duration flags."""
    parser.add_argument("--tokens-in", type=int, default=None, help="Optional input token count")
    parser.add_argument("--tokens-out", type=int, default=None, help="Optional output token count")
    parser.add_argument("--cost-usd", type=float, default=None, help="Optional estimated USD cost")
    parser.add_argument("--duration-ms", type=int, default=None, help="Optional wall-clock duration in ms")


def _add_task_review_and_approve_parsers(task_sub: Any) -> None:
    """Register `task review` and `task approve` subparsers including transitional health waivers."""
    p_trev = _add_flags(task_sub.add_parser("review", help="Submit a working task for review"), (
        ("--id", {"required": True, "help": "Task ID to submit for review"}),
        ("--agent", {"required": True, "help": "Agent submitting for review"}),
        ("--summary", {"required": True, "help": "Summary of changes and verification"}),
        ("--verification-cmd", {"default": None, "help": "Verification command run"}),
        ("--diffstat", {"default": None, "help": "Diffstat summary"}),
        ("--model", {"default": None, "help": "Optional foundation model identifier (falls back to STIGMERIG_MODEL)"}),
        ("--evidence", {"action": "append", "default": None, "dest": "evidence", "help": "Repeatable evidence artifact path"}),
        ("--touched", {"action": "append", "default": None, "dest": "touched_paths", "help": "Repeatable modified path for friction and test-lock checks"}),
        ("--check-code-health", {"action": "store_true", "default": False, "help": "Enforce monotonic code-health diff ratchet"}),
        ("--health-waiver", {"default": None, "help": "Transitional waiver target <path:unit:metric> (loc|cc|params)"}),
        ("--waiver-reason", {"default": None, "help": "Justification for transitional code-health waiver (>=20 chars)"}),
        ("--waiver-payback", {"default": None, "help": "Follow-up payback title with <=90d \x40remove-when tag"}),
        ("--friction", {"action": "append", "default": None, "dest": "friction_notes", "help": "Repeatable post-ship tooling or workflow friction note"}),
        ("--json", {"action": "store_true", "default": False, "help": "Emit structured JSON output (default)"}),
    ))
    _add_usage_flags(p_trev); _add_task_receipt_flags(p_trev, include_summary=False)
    p_tapp = _add_flags(task_sub.add_parser("approve", help="Approve a task in review (transitions directly to done)"), (
        ("--id", {"required": True, "help": "Task ID to approve"}),
        ("--verifier", {"required": True, "help": "Independent verifying agent"}),
        ("--session-id", {"default": None, "help": "Optional session or run identifier"}),
        ("--model", {"default": None, "help": "Optional foundation model identifier (falls back to STIGMERIG_MODEL)"}),
        ("--evidence", {"action": "append", "default": None, "dest": "evidence", "help": "Repeatable evidence artifact path"}),
        ("--touched", {"action": "append", "default": None, "dest": "touched_paths", "help": "Repeatable modified path for friction and test-lock checks"}),
        ("--follow-up", {"action": "append", "default": None, "dest": "follow_ups", "help": "Repeatable follow-up task title to spawn on approval"}),
        ("--check-code-health", {"action": "store_true", "default": False, "help": "Enforce monotonic code-health diff ratchet"}),
        ("--approve-health-waiver", {"action": "store_true", "default": False, "help": "Approve pending transitional code-health waiver and spawn payback follow-up"}),
    ))
    _add_usage_flags(p_tapp); _add_task_receipt_flags(p_tapp, include_summary=True)


def _add_nist_report_flags(parser: Any) -> None:
    for flag, opts in (
        ("--format", {"choices": ("json", "markdown"), "default": "json", "help": "Output format"}),
        ("--output", {"default": None, "help": "Optional output file path"}),
        ("--require-control", {"action": "append", "default": None, "dest": "require_controls", "help": "Repeatable control ID required to have status 'met' (exit 1 if missing or unmet)"}),
        ("--strict", {"action": "store_true", "default": False, "help": "Fail closed (exit 1) if any control in the report is not 'met'"}),
        ("--min-entries", {"type": int, "default": None, "dest": "min_entries", "help": "Fail closed (exit 1) if verified audit entries are below this floor (anti-truncation)"}),
        ("--witness", {"default": None, "help": "Optional witness JSON receipt to evaluate AU-10 signed-tag status"}),
    ):
        parser.add_argument(flag, **opts)


def _add_audit_and_board_parsers(subparsers: Any) -> None:
    """Register `audit`, `nist`, and `board` subparsers."""
    audit_sub = subparsers.add_parser("audit", help="Manage WORM hash-chain audit log").add_subparsers(dest="subcommand", required=True)
    p_alog = audit_sub.add_parser("log", help="Append an audit record")
    for flag, hlp in (("--task", "Task ID"), ("--action", "Action description"), ("--agent", "Acting agent"), ("--status", "Verification status")):
        p_alog.add_argument(flag, required=True, help=hlp)
    p_alog.add_argument("--payload", default="", help="Optional event payload string")
    p_averify = audit_sub.add_parser("verify", help="Verify SHA-256 hash-chain integrity")
    p_averify.add_argument("--json", action="store_true", default=False, help="Emit structured JSON verification payload with Merkle root")
    p_averify.add_argument("--witness", default=None, help="Verify a witness JSON receipt alongside the local audit chain (exit 1 if either fails)")
    p_averify.add_argument("--receipt", default=None, help="Verify a detached Ed25519 signed receipt JSON file")
    p_averify.add_argument("--public-key", default=None, dest="public_key", help="Optional base64 Ed25519 public key override for --receipt verification")
    p_averify.add_argument("--min-entries", type=int, default=None, dest="min_entries", help="Fail closed if verified audit entries are below this floor (anti-truncation)")
    p_arcpt = audit_sub.add_parser("receipt", help="Export a detached Ed25519 signed receipt for an audit entry")
    p_arcpt.add_argument("--entry-id", type=int, required=True, dest="entry_id", help="Audit log entry ID to sign")
    p_arcpt.add_argument("--out", default=None, help="Optional output path (defaults to <rig_dir>/receipts/<entry_id>.receipt.json)")
    p_arcpt.add_argument("--json", action="store_true", default=False, help="Emit structured JSON receipt output")
    p_asum = audit_sub.add_parser("summary", help="Emit compact read-only audit digest without raw payloads")
    p_asum.add_argument("--json", action="store_true", default=False, help="Emit structured JSON audit summary")
    p_asum.add_argument("--min-entries", type=int, default=None, dest="min_entries", help="Fail closed if verified audit entries are below this floor (anti-truncation)")
    _add_nist_report_flags(audit_sub.add_parser("report", help="Export zero-drag NIST AI 600-1 / SP 800-218A / CAISI compliance report"))
    nist_sub = subparsers.add_parser("nist", help="Alias for NIST AI compliance report commands").add_subparsers(dest="subcommand", required=True)
    _add_nist_report_flags(nist_sub.add_parser("report", help="Export zero-drag NIST AI 600-1 / SP 800-218A / CAISI compliance report"))
    p_awit = audit_sub.add_parser("witness", help="Export, anchor, or verify Merkle audit witness JSON")
    for flag, opts in (
        ("--output", {"default": None, "help": "Optional output file path"}),
        ("--anchor-git-tag", {"default": None, "dest": "anchor_git_tag", "help": "Create annotated git tag binding witness merkle_root"}),
        ("--sign", {"action": "store_true", "default": False, "help": "Create cryptographically signed git tag (git tag -s; requires --anchor-git-tag)"}),
        ("--verify", {"default": None, "dest": "verify_path", "help": "Verify an existing witness JSON file against live audit.db"}),
        ("--min-entries", {"type": int, "default": None, "dest": "min_entries", "help": "Fail closed if live audit entries are below this floor (requires --verify)"}),
    ):
        p_awit.add_argument(flag, **opts)
    subparsers.add_parser("board", help="Sync Task_Board.md").add_subparsers(dest="subcommand", required=True).add_parser("sync", help="Synchronize markdown board from queue.db")


def _add_task_claim_and_list_parsers(task_sub: Any) -> None:
    """Register `task list`, `task get`, and `task claim` subparsers cleanly."""
    _add_flags(task_sub.add_parser("list", help="List active tasks (pass --all for closed history)"), (
        ("--status", {"default": None, "help": "Filter by status (todo, working, review, done, blocked)"}),
        ("--parent", {"default": None, "help": "Filter by parent ID"}), ("--team", {"default": None, "help": "Filter by team namespace"}),
        ("--all", {"action": "store_true", "default": False, "dest": "include_all", "help": "Include closed tasks (done, cancelled, canceled, archived)"}),
        ("--raw", {"action": "store_true", "default": False, "help": "Emit full indented task JSON without truncation"}),
        ("--json", {"action": "store_true", "default": False, "help": "Emit full indented JSON array"}),
        ("--compact", {"action": "store_true", "default": False, "help": "Emit single-line compact JSON (requires --json)"}),
        ("--card", {"action": "store_true", "default": False, "help": "Render compact 4-line Review Decision Cards"}),
        ("--allow-personal", {"action": "store_true", "default": False, "dest": "allow_personal", "help": "Include personal-queue tasks (airgap override)"}),
    ))
    p_tget = task_sub.add_parser("get", help="Retrieve task details")
    p_tget.add_argument("--id", required=True, help="Task ID to inspect")
    p_tget.add_argument("--allow-personal", action="store_true", default=False, dest="allow_personal", help="Permit reading personal-queue task (airgap override)")
    p_tget.add_argument("--json", action="store_true", default=False, help="Emit structured JSON task payload")
    _add_flags(task_sub.add_parser("claim", help="Claim a task with lease TTL"), (
        ("--id", {"required": False, "default": None, "help": "Task ID to claim"}),
        ("--next", {"action": "store_true", "default": False, "help": "Atomically claim highest-priority unblocked todo task"}),
        ("--parent", {"default": None, "help": "Filter candidate tasks by parent epic ID when using --next"}),
        ("--agent", {"required": True, "help": "Agent claiming the task"}),
        ("--ttl", {"type": int, "default": 1800, "help": "Lease TTL in seconds (default 1800)"}),
        ("--paths", {"action": "append", "default": None, "dest": "paths", "help": "Repeatable advisory POSIX glob path lease"}),
        ("--force-backpressure", {"action": "store_true", "help": "Override review-queue backpressure"}),
        ("--allow-personal", {"action": "store_true", "default": False, "dest": "allow_personal", "help": "Allow claiming personal-queue task (airgap override)"}),
        ("--json", {"action": "store_true", "help": "Emit structured JSON claim receipt"}),
    ))


def _add_task_done_parser(task_sub: Any) -> None:
    """Register `task done` subparser."""
    import argparse

    p_tdone = _add_flags(task_sub.add_parser("done", help="Complete a task with anti-self-approval gate"), (
        ("--id", {"required": True, "help": "Task ID to mark done"}),
        ("--agent", {"required": True, "help": "Agent completing the task"}),
        ("--verifier", {"default": None, "help": "Independent verifying agent"}),
        ("--allow-self-approval", {"action": "store_true", "help": "Bypass anti-self-approval enforcement"}),
        ("--session-id", {"default": None, "help": "Optional session or run identifier"}),
        ("--model", {"default": None, "help": "Optional foundation model identifier (falls back to STIGMERIG_MODEL)"}),
        ("--evidence", {"action": "append", "default": None, "dest": "evidence", "help": "Repeatable path to evidence artifact to hash-bind on completion"}),
        ("--follow-up", {"action": "append", "default": None, "dest": "follow_ups", "help": "Repeatable follow-up task title to spawn on completion"}),
        ("--diffstat", {"default": None, "help": "Optional diffstat, numstat, or key-value diff metrics summary"}),
        ("--touched", {"action": "append", "default": None, "dest": "touched_paths", "help": "Repeatable modified path for friction and test-lock checks"}),
        ("--check-code-health", {"action": "store_true", "default": False, "help": "Enforce monotonic code-health diff ratchet"}),
        ("--friction", {"action": "append", "default": None, "dest": "friction_notes", "help": "Repeatable post-ship tooling or workflow friction note"}),
        ("--rework-rounds", {"type": int, "default": 0, "dest": "rework_rounds", "help": "Optional non-negative count of review rework loops for rework_rate telemetry"}),
        ("--compact", {"action": "store_true", "default": False, "help": "Emit single-line compact JSON output"}),
        ("--json", {"action": "store_true", "default": False, "help": "Emit structured JSON output (default)"}),
        ("--health-waiver", {"default": None, "help": argparse.SUPPRESS}),
        ("--waiver-reason", {"default": None, "help": argparse.SUPPRESS}),
        ("--waiver-payback", {"default": None, "help": argparse.SUPPRESS}),
    ))
    _add_usage_flags(p_tdone); _add_task_receipt_flags(p_tdone, include_summary=True)


def _add_task_submit_parser(task_sub: Any) -> None:
    p_tsub = task_sub.add_parser("submit", help="Run optional gate and submit a working task for review with terse output")
    p_tsub.add_argument("--id", required=True, help="Task ID to submit")
    p_tsub.add_argument("--agent", default="antigravity", help="Agent submitting the task")
    p_tsub.add_argument("--summary", default="Ready for review", help="Brief summary")
    p_tsub.add_argument("--gate-changed", action="store_true", default=False, dest="gate_changed", help="Run gate --changed before submitting")
    p_tsub.add_argument("--evidence", action="append", default=None, help="Repeatable evidence file path")
    p_tsub.add_argument("--format", choices=("json", "terse"), default="terse", help="Output format (json or terse)")


_CLI_HELP_EPILOG = (
    "Command Tiers:\n"
    "  Daily Loop:         task, plan, board, refocus, guide\n"
    "  Quality & Security: gate, traps, secrets, health, pushback, hook\n"
    "  Oversight & Release: audit, nist, telemetry, press, version\n"
    "  Governance & Admin: init, doctor, policy, escalation, checkpoint, worktree, install, mcp, ui"
)


def _add_task_cancel_and_defer_parsers(task_sub: Any) -> None:
    """Attach task cancel and defer subparsers."""
    for name, title, hlp in (
        ("cancel", "Cancel a task (terminal)", "Cancellation reason"),
        ("defer", "Defer a task back to todo with deferred tag", "Deferral reason"),
    ):
        p = task_sub.add_parser(name, help=title)
        for flag, fhlp in (("--id", "Task ID"), ("--agent", "Reporting agent"), ("--reason", hlp)):
            p.add_argument(flag, required=True, help=fhlp)
        p.add_argument("--json", action="store_true", help="Emit structured JSON output")


def build_parser() -> Any:
    """Build StigmeRig argument parser."""
    import argparse

    class _HintArgumentParser(argparse.ArgumentParser):
        def error(self, message: str) -> Any:
            if "--mode" in message and "init" in self.prog:
                hint = "Fix: use '--profile {solo,team,enterprise}' instead of '--mode'"
            else:
                hint = f"Fix: run '{self.prog} --help'"
            print(hint, file=sys.stderr)
            super().error(message)

    parser = _HintArgumentParser(
        prog="stigmerig", description="Sovereign local-first multi-agent stigmergy coordination engine",
        epilog=_CLI_HELP_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--rig-dir", type=str, default=None, help="Path to .stigmerig state directory (defaults to $STIGMERIG_ROOT or .stigmerig)")
    subparsers = parser.add_subparsers(dest="command", required=True, parser_class=_HintArgumentParser)
    _add_init_parser(subparsers)
    task_sub = subparsers.add_parser("task", help="Manage task lifecycle").add_subparsers(dest="subcommand", required=True)
    _add_task_submit_parser(task_sub)
    _add_flags(task_sub.add_parser("create", help="Create a new task"), (
        ("--id", {"required": True, "help": "Unique task ID (e.g. TASK-001)"}), ("--title", {"required": True, "help": "Task summary title"}),
        ("--parent", {"default": None, "help": "Parent task or epic ID"}), ("--tags", {"default": None, "help": "Comma-separated tags"}),
        ("--author", {"default": None, "help": "Author agent or operator name"}),
        ("--archetype", {"default": "diff_synthesizer", "help": "Agent archetype (diff_synthesizer, unit_tester, prose_auditor, topology_reader, etc.)"}),
        ("--priority", {"type": int, "default": 100, "help": "Integer priority (default 100)"}),
        ("--team", {"default": "default", "help": "Tenant team namespace slug (default 'default')"}),
    ))
    _add_task_claim_and_list_parsers(task_sub)
    _add_task_done_parser(task_sub)
    _add_task_review_and_approve_parsers(task_sub)
    p_tfail = _add_flags(task_sub.add_parser("fail", help="Mark a task as blocked or failed"), (
        ("--id", {"required": True, "help": "Task ID"}), ("--agent", {"required": True, "help": "Reporting agent"}),
        ("--reason", {"required": True, "help": "Blocker reason description"}),
        ("--friction", {"action": "append", "default": None, "dest": "friction_notes", "help": "Repeatable post-ship tooling or workflow friction note"}),
    ))
    _add_task_receipt_flags(p_tfail, include_summary=True)
    _add_task_cancel_and_defer_parsers(task_sub)
    _add_audit_and_board_parsers(subparsers)
    _add_extension_parsers(subparsers)
    return parser


def _resolve_rig_dir_light(override: Optional[Path | str] = None) -> Path:
    if override:
        return Path(override).resolve()
    env_root = os.environ.get("STIGMERIG_ROOT")
    if env_root:
        return Path(env_root).resolve()
    return (Path.cwd() / ".stigmerig").resolve()


def _dispatch_verify_bundle_stateless(args: argparse.Namespace) -> int:
    from stigmerig import cli_dispatch

    _validate_stateless_cli_paths(args)
    rig_dir = _resolve_rig_dir_light(args.rig_dir) if args.rig_dir else (Path.cwd() / ".stigmerig").resolve()
    return cli_dispatch.run_verify_bundle_stateless(args, _write_output, rig_dir=rig_dir)


def _emit_rbac_summary(summary: Mapping[str, Any], as_json: bool, strict: bool = False) -> int:
    from stigmerig.telemetry import format_mcp_rbac_text

    print(json.dumps(summary, indent=2) if as_json else format_mcp_rbac_text(summary))
    return 1 if (strict and int(summary.get("deny") or 0) > 0) else 0


def _dispatch_policy_or_version(args: argparse.Namespace) -> int:
    _validate_cli_args(args)
    raw_rig = Path(args.rig_dir) if args.rig_dir else (Path(os.environ["STIGMERIG_ROOT"]) if os.environ.get("STIGMERIG_ROOT") else (Path.cwd() / ".stigmerig"))
    if args.command == "version":
        from stigmerig.cli_dispatch import run_version_command

        return run_version_command(args, raw_rig)
    from stigmerig.policy import run_policy_command

    return run_policy_command(args, raw_rig)


def _dispatch_stateless_extra(args: argparse.Namespace) -> Optional[int]:
    """Execute install, mcp, ui, policy, version, rbac, and offline verify-bundle stateless commands."""
    if args.command == "install":
        from stigmerig.skills_installer import run_install_command

        _validate_cli_args(args)
        return run_install_command(args)
    if args.command == "mcp":
        from stigmerig.mcp_server import run_mcp_command

        return run_mcp_command(args)
    if args.command == "ui":
        from stigmerig.ui_lifecycle import run_ui_command

        return run_ui_command(args)
    if args.command in ("policy", "version"):
        return _dispatch_policy_or_version(args)
    if args.command == "telemetry" and getattr(args, "subcommand", None) == "bundle" and getattr(args, "verify_bundle", None) is not None:
        return _dispatch_verify_bundle_stateless(args)
    if args.command == "telemetry" and getattr(args, "subcommand", None) == "rbac":
        from stigmerig.telemetry import summarize_mcp_rbac_dir

        _validate_cli_args(args)
        raw_rig = Path(args.rig_dir) if args.rig_dir else (Path(os.environ["STIGMERIG_ROOT"]) if os.environ.get("STIGMERIG_ROOT") else (Path.cwd() / ".stigmerig"))
        strict = bool(getattr(args, "strict", False))
        summary = summarize_mcp_rbac_dir(raw_rig, strict=True) if strict else summarize_mcp_rbac_dir(raw_rig)
        return _emit_rbac_summary(summary, bool(getattr(args, "json", False)), strict=strict)
    return None


def _validate_stateless_cli_paths(args: argparse.Namespace) -> None:
    """Validate character invariants and path flags for stateless CLI subcommands."""
    _validate_cli_char_invariants(args)
    for flag_name, is_dir in (("rig_dir", True), ("path", True), ("root", True), ("plans_dir", True), ("plan", False)):
        if (raw := getattr(args, flag_name, None)) is None:
            continue
        if is_dir:
            _validate_single_cli_dir(f"--{flag_name.replace('_', '-')}", raw)
            continue
        p = Path(str(os.fspath(raw)))
        if any(_bad_part(part, out=True) for c in (p, p.resolve()) for part in c.parts):
            raise ValueError(f"--{flag_name} '{p}' must not target '.git', '.worktrees', or '.env'")
    if (raw_paths := getattr(args, "paths", None)) is not None:
        items = [raw_paths] if isinstance(raw_paths, (str, os.PathLike)) else raw_paths
        allow_env = getattr(args, "command", None) == "secrets"
        for item in items:
            s_item = str(os.fspath(item))
            if not s_item.strip():
                raise ValueError("--paths must not be empty or whitespace")
            p = Path(s_item)
            if any(_bad_part(part, out=not allow_env) for c in (p, p.resolve()) for part in c.parts):
                raise ValueError(f"--paths '{p}' must not target protected directories")


def _add_doctor_parser(subparsers: Any) -> Any:
    return _add_flags(subparsers.add_parser("doctor", help="Run read-only 4-chunk Cowan health triage"), (
        ("--json", {"action": "store_true", "default": False, "help": "Emit structured JSON triage report"}),
        ("--compact", {"action": "store_true", "default": False, "help": "Emit single-line CI status summary (cannot combine with --json or --fix-preview)"}),
        ("--fix-preview", {"action": "store_true", "default": False, "dest": "fix_preview", "help": "Emit ordered read-only remediation plan (cannot combine with --compact)"}),
        ("--guided", {"action": "store_true", "default": False, "dest": "guided", "help": "Emit Cowan-capped plain-English repair preview with copyable fix commands (read-only)"}),
        ("--fix", {"action": "store_true", "default": False, "dest": "fix", "help": "Apply safe allowlisted idempotent remediations (fail closed on unsafe states)"}),
        ("--dry-run", {"action": "store_true", "default": False, "dest": "dry_run", "help": "Preview --fix actions without modifying disk"}),
        ("--check-skills", {"action": "store_true", "default": False, "dest": "check_skills", "help": "Include read-only installed skill drift and version check"}),
        ("--release-check", {"action": "store_true", "default": False, "dest": "release_check", "help": "Run read-only release parity, pin, lease, and gh auth checks"}),
        ("--check-python-compat", {"action": "store_true", "default": False, "dest": "check_python_compat", "help": "Run offline Python >=3.10 AST check (requires --release-check)"}),
        ("--markdown", {"action": "store_true", "default": False, "help": "Emit redacted 4-chunk GitHub/PR-ready Markdown triage report"}),
        ("--strict", {"action": "store_true", "default": False, "help": "Exit 1 on warnings as well as critical issues"}),
        ("--output", {"default": None, "help": "Output file path (prints to stdout if omitted)"}),
    ))


def _validate_doctor_mode_flags(as_json: bool, as_compact: bool, fix_preview: bool, as_markdown: bool, *, guided: bool = False) -> None:
    if as_compact and as_json:
        raise ValueError("--compact cannot be combined with --json")
    if as_compact and fix_preview:
        raise ValueError("--compact cannot be combined with --fix-preview")
    if as_markdown and (as_json or as_compact or fix_preview):
        raise ValueError("--markdown cannot be combined with --json, --compact, or --fix-preview")
    if guided and (as_compact or as_markdown or fix_preview):
        raise ValueError("--guided cannot be combined with --compact, --markdown, or --fix-preview")


def _render_doctor_output(args: argparse.Namespace, report: dict[str, Any]) -> str:
    from stigmerig.doctor import (
        build_doctor_fix_preview,
        build_doctor_guided_preview,
        format_doctor_compact,
        format_doctor_fix_preview_text,
        format_doctor_guided_text,
        format_doctor_markdown,
        format_doctor_text,
    )

    as_json = bool(getattr(args, "json", False))
    if bool(getattr(args, "guided", False)):
        guided = build_doctor_guided_preview(report)
        return json.dumps(guided, indent=2) if as_json else format_doctor_guided_text(guided)
    if bool(getattr(args, "fix_preview", False)):
        preview = build_doctor_fix_preview(report)
        return json.dumps(preview, indent=2) if as_json else format_doctor_fix_preview_text(preview)
    if bool(getattr(args, "markdown", False)):
        return format_doctor_markdown(report)
    if as_json:
        return json.dumps(report, indent=2)
    if bool(getattr(args, "compact", False)):
        return format_doctor_compact(report)
    return format_doctor_text(report)


def _validate_doctor_fix_flags(do_fix: bool, dry_run: bool, fix_preview: bool, as_compact: bool, as_markdown: bool, out_path: Any) -> None:
    if dry_run and not do_fix:
        raise ValueError("--dry-run requires --fix")
    if do_fix and (fix_preview or as_compact or as_markdown or out_path is not None):
        raise ValueError("--fix cannot be combined with --fix-preview, --compact, --markdown, or --output")


def _handle_doctor_release_check(args: argparse.Namespace) -> int:
    from stigmerig.doctor import format_doctor_release_check_text, run_doctor_release_check

    if any((
        bool(getattr(args, "compact", False)),
        bool(getattr(args, "markdown", False)),
        bool(getattr(args, "guided", False)),
        bool(getattr(args, "fix_preview", False)),
        bool(getattr(args, "fix", False)),
        bool(getattr(args, "dry_run", False)),
        bool(getattr(args, "check_skills", False)),
        getattr(args, "output", None) is not None,
    )):
        raise ValueError("--release-check cannot be combined with other doctor mode flags or --output")
    res = run_doctor_release_check(
        _resolve_rig_dir_light(args.rig_dir),
        check_python_compat=bool(getattr(args, "check_python_compat", False)),
    )
    print(json.dumps(res, indent=2) if bool(getattr(args, "json", False)) else format_doctor_release_check_text(res))
    return 0 if res["ok"] else 1


def _validate_doctor_compat_and_release(args: argparse.Namespace) -> Optional[int]:
    if bool(getattr(args, "release_check", False)):
        return _handle_doctor_release_check(args)
    if bool(getattr(args, "check_python_compat", False)):
        raise ValueError("--check-python-compat requires --release-check")
    return None


def _run_doctor_cli(args: argparse.Namespace) -> int:
    from stigmerig.doctor import format_doctor_fix_text, run_rig_doctor, run_rig_doctor_fix

    rel_rc = _validate_doctor_compat_and_release(args)
    if rel_rc is not None:
        return rel_rc
    as_json, as_compact = bool(getattr(args, "json", False)), bool(getattr(args, "compact", False))
    fix_preview, do_fix = bool(getattr(args, "fix_preview", False)), bool(getattr(args, "fix", False))
    dry_run, as_markdown = bool(getattr(args, "dry_run", False)), bool(getattr(args, "markdown", False))
    guided = bool(getattr(args, "guided", False))
    strict, out_path = bool(getattr(args, "strict", False)), getattr(args, "output", None)
    _validate_doctor_fix_flags(do_fix, dry_run, fix_preview, as_compact, as_markdown, out_path)
    if do_fix and guided:
        raise ValueError("--fix cannot be combined with --guided")
    if guided and out_path is not None:
        raise ValueError("--guided cannot be combined with --output")
    _validate_doctor_mode_flags(as_json, as_compact, fix_preview, as_markdown, guided=guided)
    if do_fix:
        raw_rig = Path(args.rig_dir) if args.rig_dir else Path(".stigmerig")
        res = run_rig_doctor_fix(raw_rig, check_skills=bool(getattr(args, "check_skills", False)), dry_run=dry_run, strict=strict)
        print(json.dumps(res, indent=2) if as_json else format_doctor_fix_text(res))
        return int(res["exit_code"])
    rig_dir = _resolve_rig_dir_light(args.rig_dir)
    if out_path is not None:
        _write_output(out_path, None, rig_dir)
    report = run_rig_doctor(rig_dir, check_skills=bool(getattr(args, "check_skills", False)), strict=strict)
    body = _render_doctor_output(args, report)
    if out_path is not None:
        _write_output(out_path, body if body.endswith("\n") else body + "\n", rig_dir)
        print(f"Wrote doctor report to {out_path}")
    else:
        print(body)
    if strict:
        return 0 if report["status"] == "healthy" else 1
    return 1 if report["status"] == "critical" else 0


def _dispatch_stateless_cli(args: argparse.Namespace, parser: argparse.ArgumentParser) -> Optional[int]:
    """Execute subcommands that run without queue or audit databases."""
    import importlib

    cmd, sub = args.command, getattr(args, "subcommand", None)
    if cmd == "health":
        from stigmerig.health import run_health_command, validate_health_cli_args

        validate_health_cli_args(args, parser)
        return run_health_command(args)
    if cmd == "doctor":
        return _run_doctor_cli(args)
    if cmd == "refocus":
        return _run_refocus_stateless_cli(args)
    table = {
        ("traps", None): ("stigmerig.traps_cli", "run_traps_command", True, True),
        ("guide", None): ("stigmerig.guide", "run_guide_command", True, False),
        ("gate", None): ("stigmerig.gate", "run_gate_command", True, True),
        ("secrets", "scan"): ("stigmerig.leaks", "run_secrets_command", False, False),
        ("worktree", "recover"): ("stigmerig.gitops", "run_worktree_recover_command", False, False),
        ("checkpoint", None): ("stigmerig.gitops", "run_checkpoint_command", False, False),
        ("plan", "phases"): ("stigmerig.plan", "run_plan_command", False, False),
        ("plan", "wip"): ("stigmerig.plan", "run_plan_command", False, False),
    }
    if (spec := table.get((cmd, sub)) or table.get((cmd, None))) is None:
        return _dispatch_stateless_extra(args)
    mod_name, fn_name, full_val, pass_rig = spec
    _validate_cli_args(args) if full_val else _validate_stateless_cli_paths(args)
    fn = getattr(importlib.import_module(mod_name), fn_name)
    return fn(args, _resolve_rig_dir_light(args.rig_dir)) if pass_rig else fn(args)


def _sync_existing_rig_icm(rig: Any) -> int:
    """Sync ICM markers for an initialized or legacy rig directory without opening audit.db."""
    hint = rig.scaffold_icm(sync_icm=True)
    print(f"Synchronized StigmeRig ICM in {rig.rig_dir}")
    if hint:
        print(hint)
    return 0


def _finalize_init_rig(args: argparse.Namespace, rig: Any) -> int:
    profile = getattr(args, "profile", None)
    hint = rig.init_rig(
        scaffold_icm=not getattr(args, "no_icm", False),
        sync_icm=getattr(args, "sync_icm", False),
        profile=profile,
    )
    if profile is None:
        from stigmerig.policy_tiers import format_solo_init_chunks

        for line in format_solo_init_chunks(rig.rig_dir, hint):
            print(line)
        return 0
    print(f"Initialized StigmeRig in {rig.rig_dir} (profile={profile})")
    if hint:
        print(hint)
    if not (rig.rig_dir / "traps.json").exists():
        print("Tip: seed polyglot starter traps with 'stigmerig traps seed --pack <go|rust|python|typescript|appsec|all>'")
    return 0


def _preview_init_icm_targets(rig: Any, prefix: str, would_create: list[str]) -> str:
    """Append missing AGENTS/sidecar/CONTEXT targets and return the ICM action."""
    agents_md = rig.rig_dir.parent / "AGENTS.md"
    sidecar = rig.rig_dir / "AGENTS.stigmerig.md"
    if not agents_md.exists():
        would_create.append("AGENTS.md")
        icm_action = "create_agents_md"
    elif not sidecar.exists():
        would_create.append(f"{prefix}/AGENTS.stigmerig.md")
        icm_action = "create_sidecar"
    else:
        icm_action = "keep_existing"
    if not (rig.rig_dir.parent / "CONTEXT.md").exists():
        would_create.append("CONTEXT.md")
    return icm_action


def _preview_init_icm_and_files(rig: Any, scaffold_icm: bool, has_profile: bool) -> tuple[list[str], str]:
    """Read-only preview of files init would create and the resulting ICM action."""
    from stigmerig.db import _is_link_or_junction

    rig._validate_icm_paths(include_icm_files=scaffold_icm)
    if (scaffold_icm or has_profile) and _is_link_or_junction(rig.rig_dir / "rig.json"):
        raise ValueError(f"Refusing symlink or junction for rig.json: {rig.rig_dir / 'rig.json'}")
    if scaffold_icm and _is_link_or_junction(rig.rig_dir.parent / "CONTEXT.md"):
        raise ValueError(f"Refusing symlink or junction for CONTEXT.md: {rig.rig_dir.parent / 'CONTEXT.md'}")

    prefix = rig.rig_dir.name
    would_create: list[str] = [prefix] if not rig.rig_dir.exists() else []
    for exists, label in (
        (rig.tasks_dir.exists(), f"{prefix}/tasks/"),
        (rig.queue_db_path.is_file(), f"{prefix}/queue.db"),
        (rig.audit_db_path.is_file(), f"{prefix}/audit.db"),
        (rig.board_path.exists(), f"{prefix}/Task_Board.md"),
    ):
        if not exists:
            would_create.append(label)

    if (scaffold_icm or has_profile) and not (rig.rig_dir / "rig.json").exists():
        would_create.append(f"{prefix}/rig.json")
    if not scaffold_icm:
        return would_create, "skipped"
    return would_create, _preview_init_icm_targets(rig, prefix, would_create)


def _preview_init_rig_json(rig_dir: Path, profile: Optional[str], scaffold_icm: bool) -> dict[str, Any]:
    """Read-only preview of rig.json profile additions, changes, and redacted warnings."""
    from stigmerig import policy
    from stigmerig.db_helpers import DEFAULT_RIG_JSON_TEMPLATE, merge_rig_profile_dict

    existing, had_existing, _pre_sha, err_code = policy._load_existing_rig(rig_dir)
    if err_code is not None or existing is None:
        return {"ok": False, "exit_code": 2, "error": err_code or "invalid_rig_json"}
    guess = policy._guess_current_profile(existing)
    if profile and (had_existing or not scaffold_icm):
        diff = policy.diff_rig_profile(rig_dir, profile)
        if not diff.get("ok"):
            return {"ok": False, "exit_code": int(diff.get("exit_code", 2)), "error": diff.get("error", "invalid_rig_json")}
        return {
            "ok": True,
            "current_profile_guess": diff["current_profile_guess"],
            "rig_json_additions": diff["additions"],
            "rig_json_changes": diff["changes"],
            "policy_warnings_after": diff["policy_warnings_after"],
        }
    if not had_existing and scaffold_icm:
        base_tpl = json.loads(DEFAULT_RIG_JSON_TEMPLATE)
        if profile:
            additions, changes = policy._compute_patch_diff({}, merge_rig_profile_dict(base_tpl, profile))
        else:
            additions, changes = base_tpl, {}
        return {"ok": True, "current_profile_guess": guess, "rig_json_additions": additions, "rig_json_changes": changes, "policy_warnings_after": []}
    warnings = policy._validate_raw_policy_dict(existing, rig_dir) if had_existing else []
    return {"ok": True, "current_profile_guess": guess, "rig_json_additions": {}, "rig_json_changes": {}, "policy_warnings_after": warnings}


def _format_init_dry_run_text(payload: dict[str, Any]) -> str:
    """Render concise human-readable text for `stigmerig init --dry-run`."""
    target = payload.get("profile") or "default"
    lines = [
        f"Init Dry Run: {payload['current_profile_guess']} -> {target} | "
        f"would_create={len(payload['would_create'])} | icm={payload['icm_action']}"
    ]
    for item in payload["would_create"]:
        lines.append(f"  + file {item}")
    for key, val in payload["rig_json_additions"].items():
        lines.append(f"  + rig.json {key}={json.dumps(val)}")
    for key, diff in payload["rig_json_changes"].items():
        lines.append(f"  ~ rig.json {key}: {diff['from']} -> {diff['to']}")
    for warn in payload["policy_warnings_after"]:
        lines.append(f"  ! {warn.get('code', 'warning')}: {warn.get('message', '')}")
    return "\n".join(lines)


def _emit_init_dry_run_error(err_code: str, as_json: bool) -> int:
    if as_json:
        print(json.dumps({"ok": False, "dry_run": True, "error": err_code}, indent=2))
    else:
        print(f"[ERROR] init --dry-run failed: {err_code}", file=sys.stderr)
    return 2


def _run_init_dry_run(args: argparse.Namespace, rig: Any) -> int:
    """Execute zero-write `stigmerig init --dry-run [--json]` preview."""
    scaffold_icm = not bool(getattr(args, "no_icm", False))
    profile = getattr(args, "profile", None)
    as_json = bool(getattr(args, "json", False))
    try:
        would_create, icm_action = _preview_init_icm_and_files(rig, scaffold_icm, bool(profile))
    except ValueError:
        return _emit_init_dry_run_error("policy_symlink_blocked", as_json)
    preview = _preview_init_rig_json(rig.rig_dir, profile, scaffold_icm)
    if not preview.get("ok"):
        return _emit_init_dry_run_error(str(preview.get("error") or "invalid_rig_json"), as_json)
    payload: dict[str, Any] = {
        "ok": True,
        "dry_run": True,
        "rig_dir": str(rig.rig_dir),
        "initialized": bool(rig.queue_db_path.is_file() and rig.audit_db_path.is_file()),
        "profile": profile,
        "current_profile_guess": preview["current_profile_guess"],
        "would_create": would_create,
        "rig_json_additions": preview["rig_json_additions"],
        "rig_json_changes": preview["rig_json_changes"],
        "policy_warnings_after": preview["policy_warnings_after"],
        "icm_action": icm_action,
    }
    print(json.dumps(payload, indent=2) if as_json else _format_init_dry_run_text(payload))
    return 0


def _run_init_check_budgets(args: argparse.Namespace, rig: Any) -> int:
    """Verify ICM directives and optional L0 AGENTS.md and SKILL.md budgets."""
    max_lines = getattr(args, "max_lines", None)
    max_tokens = getattr(args, "max_tokens", None)
    skills_dir = getattr(args, "skills_dir", None)
    max_skill_bytes = getattr(args, "max_skill_bytes", None)
    ok, msg = rig.check_icm()
    if not ok:
        print(f"[ERROR] {msg}", file=sys.stderr)
        return 1
    print(msg)
    if max_lines is not None or max_tokens is not None:
        from stigmerig.db import measure_agents_l0_budget

        agents_file = rig.rig_dir.parent / "AGENTS.md"
        target = agents_file if agents_file.exists() else (rig.rig_dir / "AGENTS.stigmerig.md")
        budget = measure_agents_l0_budget(
            target,
            max_lines=max_lines if max_lines is not None else 80,
            max_tokens=max_tokens if max_tokens is not None else 1200,
        )
        if not budget["ok"]:
            print(
                f"[ERROR] L0 budget exceeded in {target.name}: {budget['line_count']}/{budget['max_lines']} lines, "
                f"{budget['estimated_tokens_composite']}/{budget['max_tokens']} tokens",
                file=sys.stderr,
            )
            return 1
        print(f"L0 budget OK ({target.name}): {budget['line_count']} lines, ~{budget['estimated_tokens_composite']} tokens")
    if skills_dir is not None or max_skill_bytes is not None:
        from stigmerig.db import measure_skills_budget

        target_skills_dir = Path(skills_dir) if skills_dir is not None else (rig.rig_dir.parent / ".agents" / "skills")
        skill_budget = measure_skills_budget(
            target_skills_dir,
            max_skill_bytes=max_skill_bytes if max_skill_bytes is not None else 12000,
        )
        if not skill_budget["ok"]:
            bad = ", ".join(f"{v['name']} ({v['byte_size']}B)" for v in skill_budget["violations"])
            print(
                f"[ERROR] Skill byte budget exceeded (max {skill_budget['max_skill_bytes']}B): {bad}",
                file=sys.stderr,
            )
            return 1
        print(f"Skills budget OK ({skill_budget['skills_checked']} skills <= {skill_budget['max_skill_bytes']}B)")
    return 0


def _run_init_cli(args: argparse.Namespace, rig: Any) -> int:
    """Execute `stigmerig init` including optional dry-run and L0/SKILL.md budget checks."""
    rig_arg = getattr(args, "rig_dir", None)
    path_arg = getattr(args, "path", None)
    if (
        not getattr(args, "dry_run", False)
        and rig_arg is not None
        and path_arg is not None
        and Path(rig_arg).resolve() != Path(path_arg).resolve()
    ):
        raise ValueError(
            f"Conflicting targets: --rig-dir '{rig_arg}' and --path '{path_arg}' differ. "
            f"Fix: pass only --rig-dir '{rig_arg}' (omit --path)."
        )
    budget_flags = (
        getattr(args, "max_lines", None),
        getattr(args, "max_tokens", None),
        getattr(args, "skills_dir", None),
        getattr(args, "max_skill_bytes", None),
    )
    if any(val is not None for val in budget_flags) and not getattr(args, "check", False):
        raise ValueError("--max-lines, --max-tokens, --skills-dir, and --max-skill-bytes require --check")
    if getattr(args, "dry_run", False):
        return _run_init_dry_run(args, rig)
    if getattr(args, "check", False):
        return _run_init_check_budgets(args, rig)
    if getattr(args, "sync_icm", False) and rig.rig_dir.exists():
        return _sync_existing_rig_icm(rig)
    return _finalize_init_rig(args, rig)


def _emit_telemetry_output(text: str, label: str, output_path: Optional[str], rig_dir: Path) -> int:
    """Write or print telemetry output cleanly."""
    if output_path is not None:
        payload = text if text.endswith("\n") else text + "\n"
        _write_output(output_path, payload, rig_dir)
        print(f"Wrote {label} to {output_path}")
    else:
        print(text)
    return 0


def _run_telemetry_budget(exporter: Any, as_json: bool, strict: bool = False) -> int:
    """Emit budget envelope status (exit 2 on halt; exit 1 on downgrade with --strict)."""
    status = exporter.evaluate_budget_status(strict=True) if strict else exporter.evaluate_budget_status()
    if as_json:
        print(json.dumps(status, indent=2))
    else:
        print(
            f"BUDGET | status={status['status']} | action={status['recommended_action']} "
            f"| tokens={status['spent_tokens']} ({status['token_ratio']:.2%}) "
            f"| usd=${status['spent_usd']:.4f} ({status['cost_ratio']:.2%})"
        )
    if status["status"] in ("halt", "error"):
        return 2
    if strict and status["status"] in ("downgrade", "warn"):
        return 1
    return 0


def _run_telemetry_friction(args: argparse.Namespace, rig: Any, as_json: bool) -> int:
    from stigmerig.telemetry import render_friction_report

    limit = getattr(args, "limit", 100)
    entries = rig.read_friction(limit=limit)
    body = render_friction_report(entries, as_json=as_json)
    if getattr(args, "archive", False):
        arch = rig.archive_friction()
        if as_json:
            payload = json.loads(body)
            payload["archived_count"] = arch["archived_count"]
            payload["archive_path"] = arch["archive_path"]
            body = json.dumps(payload, indent=2)
        else:
            body = body.rstrip() + f"\n\nArchived {arch['archived_count']} entries to `{arch['archive_path']}`.\n"
    label = "friction report JSON" if as_json else "friction report"
    return _emit_telemetry_output(body, label, args.output, rig.rig_dir)


def _run_telemetry_cli(args: argparse.Namespace, rig: Any) -> int:
    """Execute `stigmerig telemetry` subcommands cleanly."""
    from stigmerig.telemetry import TelemetryExporter

    exporter = TelemetryExporter(rig)
    as_json = bool(getattr(args, "json", False))
    if args.subcommand == "budget":
        return _run_telemetry_budget(exporter, as_json, strict=bool(getattr(args, "strict", False)))
    if args.subcommand == "rbac":
        strict = bool(getattr(args, "strict", False))
        summary = exporter.summarize_mcp_rbac(strict=True) if strict else exporter.summarize_mcp_rbac()
        return _emit_rbac_summary(summary, as_json, strict=strict)
    if args.subcommand == "otel":
        inc_gov = bool(getattr(args, "include_governance", False))
        return _emit_telemetry_output(json.dumps(exporter.export_otel_genai_spans(include_governance=inc_gov), indent=2), "OTel GenAI spans", args.output, rig.rig_dir)
    if args.subcommand == "sequence":
        diag = exporter.generate_mermaid_sequence(task_id=args.task)
        return _emit_telemetry_output(diag, "sequence diagram", args.output, rig.rig_dir)
    if args.subcommand == "metrics":
        use_raw = bool(getattr(args, "raw", False))
        inc_durations = bool(getattr(args, "include_durations", False))
        body = (
            json.dumps(exporter.export_metrics_json(include_durations=inc_durations), indent=2)
            if as_json
            else exporter.generate_metrics_markdown(raw=use_raw)
        )
        label = "metrics JSON" if as_json else "metrics table"
        return _emit_telemetry_output(body, label, args.output, rig.rig_dir)
    if args.subcommand == "bands":
        body = json.dumps(exporter.evaluate_control_bands(), indent=2) if as_json else exporter.generate_bands_markdown()
        label = "control bands JSON" if as_json else "control bands markdown"
        return _emit_telemetry_output(body, label, args.output, rig.rig_dir)
    if args.subcommand == "friction":
        return _run_telemetry_friction(args, rig, as_json)
    return 0


def _collect_refocus_modified_files(rig_dir: Path) -> list[str]:
    """Return workspace-relative modified or untracked paths via one fast git status call."""
    import subprocess
    from stigmerig.db_helpers import _GIT_ENV_STRIP
    from stigmerig.safe_io import is_sentinel_guarded_path

    ws_root = rig_dir.parent.resolve()
    if not (ws_root / ".git").exists():
        return []
    clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
    try:
        proc = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "status", "--porcelain=v1", "-z", "--untracked-files=normal"],
            cwd=str(ws_root), env=clean_env, capture_output=True, text=False, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if proc.returncode != 0:
        return []
    out: list[str] = []
    for raw in proc.stdout.split(b"\x00"):
        if len(raw) < 4:
            continue
        norm = raw[3:].decode("utf-8", errors="replace").replace("\\", "/").lstrip("/")
        if not norm or norm in (".stigmerig", ".worktrees") or norm.startswith((".stigmerig/", ".worktrees/")) or norm.endswith((".db-wal", ".db-shm")):
            continue
        if is_sentinel_guarded_path(norm, ws_root):
            continue
        out.append(norm)
    return list(dict.fromkeys(out))


def _format_refocus_next_action(buckets: dict[str, list[dict[str, Any]]]) -> str:
    """Compute a single-line next action from active task buckets."""
    if buckets["review"]:
        return f"Verify and approve {buckets['review'][0]['id']}"
    if buckets["working"]:
        return f"Run targeted checks and submit {buckets['working'][0]['id']} via 'stigmerig task review'"
    if buckets["blocked"]:
        return f"Resolve blocker on {buckets['blocked'][0]['id']}"
    if buckets["todo"]:
        return f"Claim next task {buckets['todo'][0]['id']}"
    return "Queue idle; inspect uncommitted diff or create a scoped task"


def _query_active_tasks_ro(
    raw_rig: Path, team_filter: Optional[str], *, allow_personal: bool = False
) -> tuple[Path, list[dict[str, Any]]]:
    """Read active tasks using one read-only SQLite connection without importing stigmerig.db."""
    import sqlite3
    from stigmerig.db_helpers import _has_rig_reparse_link, _is_reparse_link, open_sqlite_readonly, validate_team_slug

    if _has_rig_reparse_link(raw_rig):
        raise PermissionError(f"Refusing symlink or junction rig directory: {raw_rig}")
    rig_dir = raw_rig.resolve()
    queue_db = rig_dir / "queue.db"
    audit_db = rig_dir / "audit.db"
    audit_links = (audit_db, *(audit_db.with_name(audit_db.name + s) for s in ("-wal", "-shm", "-journal")))
    if any(_is_reparse_link(p) for p in audit_links):
        raise PermissionError(f"Refusing symlink or junction database: {audit_db}")
    missing = [name for name, path in (("queue.db", queue_db), ("audit.db", audit_db)) if not path.is_file()]
    if missing:
        raise FileNotFoundError(f"Uninitialized StigmeRig directory {rig_dir} (missing {', '.join(missing)}); Fix: run 'stigmerig init'")
    norm_team = validate_team_slug(team_filter) if team_filter is not None else None
    query = "SELECT * FROM tasks WHERE status NOT IN ('done', 'cancelled', 'canceled', 'archived')"
    params: list[Any] = []
    conn = open_sqlite_readonly(queue_db, rig_dir=raw_rig)
    try:
        master = conn.execute("SELECT type, sql FROM sqlite_master WHERE name='tasks'").fetchone()
        if not master or master["type"] != "table" or "VIRTUAL TABLE" in (master["sql"] or "").upper():
            raise sqlite3.OperationalError("tasks table does not exist or is not a non-virtual base table")
        if norm_team is not None:
            cols = {c[1] for c in conn.execute("PRAGMA table_info(tasks)").fetchall()}
            if "team" in cols:
                query += " AND team = ?"
                params.append(norm_team)
            elif norm_team != "default":
                return rig_dir, []
        query += " ORDER BY priority ASC, created_at ASC, id ASC"
        rows = [dict(row) for row in conn.execute(query, params).fetchall()]
        if not allow_personal:
            rows = [r for r in rows if not _is_private_scope_task_row(r.get("team"), r.get("tags"))]
        return rig_dir, rows
    finally:
        conn.close()


def _collect_refocus_buckets_from_tasks(active_tasks: list[dict[str, Any]]) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    buckets: dict[str, list[dict[str, Any]]] = {"working": [], "review": [], "blocked": [], "todo": []}
    for task in active_tasks:
        st = str(task.get("status") or "todo").lower()
        buckets.setdefault(st, buckets["todo"]).append(task)
    return buckets, buckets["working"] + buckets["review"] + buckets["blocked"] + buckets["todo"]


def _format_resource_meter_line(meter: dict[str, Any]) -> str:
    ratio = meter.get("cache_hit_ratio")
    cache_s = "n/a" if ratio is None else f"{float(ratio) * 100:.0f}%"
    return (
        f"Meter: {int(meter.get('total_tokens') or 0)} tok | cache {cache_s} | "
        f"${float(meter.get('cost_usd') or 0.0):.2f} | {int(meter.get('duration_ms') or 0)}ms | "
        f"budget={meter.get('budget_status', 'unconfigured')}"
    )


def _format_refocus_text(rig_dir: Path, view: dict[str, Any]) -> str:
    counts, plan_wip = view["counts"], view["plan_wip"]
    plan_suffix = f" | plans={plan_wip['active_count']}/{plan_wip['max_active_plans']}" if plan_wip.get("max_active_plans") is not None else ""
    lines = [f"REFOCUS | rig={rig_dir.name} | working={counts['working']} review={counts['review']} blocked={counts['blocked']} todo={counts['todo']}{plan_suffix}"]
    for task in view["compact_tasks"]:
        parent_suffix = f" (parent: {task['parent_id']})" if task.get("parent_id") else ""
        lines.append(f"  [{task['status']}] {task['id']}: {str(task['title'])[:70]}{parent_suffix}")
    if view["total_active"] > len(view["compact_tasks"]):
        lines.append(f"  ... (+{view['total_active'] - len(view['compact_tasks'])} more active tasks)")
    mf = view["modified_files"]
    lines.append(f"Modified ({len(mf)}): {', '.join(mf[:8])}" + (f" (+{len(mf) - 8} more)" if len(mf) > 8 else "") if mf else "Modified (0): clean")
    lines.append(f"Next: {view['next_action']}")
    meter = view.get("resource_meter")
    return "\n".join(lines[:14] + [_format_resource_meter_line(meter)]) if meter is not None else "\n".join(lines[:15])


def _render_refocus(args: argparse.Namespace, rig_dir: Path, active_tasks: list[dict[str, Any]]) -> int:
    """Render compact refocus intent anchor from pre-queried active tasks."""
    from stigmerig.db_helpers import query_resource_meter_ro
    from stigmerig.plan import check_active_plans_wip

    from stigmerig.safe_io import redact_sentinel_text_in_repo

    repo_root = rig_dir.resolve().parent
    buckets, ordered = _collect_refocus_buckets_from_tasks(active_tasks)
    compact_tasks = [
        {
            "id": t["id"],
            "status": t["status"],
            "title": redact_sentinel_text_in_repo(str(t.get("title", "")), repo_root),
            "parent_id": t.get("parent_id"),
            "claimed_by": t.get("claimed_by"),
            "lease_until": t.get("lease_until"),
        }
        for t in ordered[: args.limit]
    ]
    modified_files = [] if getattr(args, "no_git", False) else _collect_refocus_modified_files(rig_dir)
    next_action = _format_refocus_next_action(buckets)
    counts = {**{k: len(buckets[k]) for k in ("working", "review", "blocked", "todo")}, "total_active": len(ordered)}
    plan_wip, resource_meter = check_active_plans_wip(rig_dir), query_resource_meter_ro(rig_dir)
    if getattr(args, "json", False):
        payload: dict[str, Any] = {"rig_dir": str(rig_dir), "counts": counts, "active_tasks": compact_tasks, "modified_files": modified_files, "next_action": next_action, "resource_meter": resource_meter}
        if plan_wip.get("max_active_plans") is not None:
            payload["plan_wip"] = {k: plan_wip[k] for k in ("ok", "active_count", "max_active_plans", "active_plans")}
        print(json.dumps(payload, indent=2))
        return 0
    print(_format_refocus_text(rig_dir, {"counts": counts, "compact_tasks": compact_tasks, "total_active": len(ordered), "modified_files": modified_files, "next_action": next_action, "plan_wip": plan_wip, "resource_meter": resource_meter}))
    return 0


def _raw_rig_dir_light(override: Optional[Path | str] = None) -> Path:
    if override:
        return Path(override)
    env_root = os.environ.get("STIGMERIG_ROOT")
    return Path(env_root) if env_root else (Path.cwd() / ".stigmerig")


def _has_sentinel_segment(value: str) -> bool:
    from urllib.parse import unquote

    candidate = value
    for _ in range(3):
        parts = [p.strip().lower() for p in candidate.replace("\\", "/").split("/") if p.strip()]
        if any(p in {"restricted", "personal", "do_not_read_unless_requested.md"} for p in parts):
            return True
        decoded = unquote(candidate)
        if decoded == candidate:
            break
        candidate = decoded
    return False


def _redact_sentinel_text(text: str, repo_root: Optional[Path] = None) -> str:
    from stigmerig.safe_io import redact_sentinel_text_in_repo

    return redact_sentinel_text_in_repo(text, repo_root)


def _is_private_scope_task_row(team: Optional[str], tags: Optional[str]) -> bool:
    if (team or "").strip().lower() == "personal":
        return True
    raw = (tags or "").strip()
    if not raw:
        return False
    if raw.startswith("["):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            return any(str(t).strip().lower() == "personal" for t in parsed)
    return any(part.strip().lower() == "personal" for part in raw.split(","))


def _load_refocus_claimed_paths(rig_dir: Path, task_id: str) -> list[str]:
    import sqlite3

    db_path = rig_dir / "queue.db"
    if not db_path.is_file():
        return []
    try:
        with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
            row = conn.execute("SELECT claimed_paths_json FROM tasks WHERE id = ?", (task_id,)).fetchone()
    except sqlite3.Error:
        return []
    if not row or not row[0]:
        return []
    try:
        items = json.loads(row[0])
    except json.JSONDecodeError:
        return []
    if not isinstance(items, list):
        return []
    from stigmerig.safe_io import is_sentinel_guarded_path

    repo_root = rig_dir.resolve().parent
    return ["[REDACTED_SENTINEL_PATH]" if is_sentinel_guarded_path(str(p), repo_root) else str(p) for p in items]


def _load_refocus_active_traps(rig_dir: Path) -> list[dict[str, str]]:
    from stigmerig.safe_io import read_regular_nonlink_json

    traps_path = rig_dir / "traps.json"
    if not traps_path.is_file():
        return []
    try:
        data = read_regular_nonlink_json(traps_path)
    except (OSError, ValueError):
        return []
    raw_list = data.get("traps", []) if isinstance(data, dict) else []
    out: list[dict[str, str]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status", "promoted")).strip().lower()
        if status not in ("", "promoted", "active"):
            continue
        out.append({"id": str(item.get("trap_id") or item.get("id") or ""), "title": _redact_sentinel_text(str(item.get("title", "")))})
        if len(out) >= 5:
            break
    return out


def _load_refocus_last_audit_hash(rig_dir: Path, task_id: str) -> Optional[str]:
    import sqlite3

    audit_db = rig_dir / "audit.db"
    if not audit_db.is_file():
        return None
    try:
        with sqlite3.connect(f"file:{audit_db}?mode=ro", uri=True) as conn:
            row = conn.execute("SELECT entry_hash FROM audit_log WHERE task_id = ? ORDER BY id DESC LIMIT 1", (task_id,)).fetchone()
            if not row:
                row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    except sqlite3.Error:
        return None
    return str(row[0]) if row and row[0] else None


def _read_refocus_head_commit(rig_dir: Path, no_git: bool) -> Optional[str]:
    if no_git:
        return None
    import subprocess

    repo_root = rig_dir.resolve().parent
    try:
        proc = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(repo_root), capture_output=True, text=True, check=False, timeout=2)
    except (OSError, subprocess.SubprocessError):
        return None
    sha = (proc.stdout or "").strip()
    return sha if proc.returncode == 0 and sha else None


def _format_refocus_task_text(packet: dict[str, Any]) -> str:
    task = packet["task"]
    head = (packet["head_commit"] or "none")[:12]
    audit = (packet["last_audit_hash"] or "none")[:12]
    paths = ", ".join(packet["claimed_paths"][:6]) or "none"
    traps = ", ".join(t["id"] for t in packet["active_traps"][:5]) or "none"
    lines = [
        f"REFOCUS TASK | {task['id']} [{task['status']}] | head={head} audit={audit}",
        f"Title: {task['title']}",
        f"Paths: {paths}",
        f"Traps: {traps}",
    ]
    joined = "\n".join(lines)
    return joined if len(joined) <= 1500 else "\n".join(lines[:3])[:1500]


def _run_refocus_task_packet(args: argparse.Namespace, rig_dir: Path, task_id: str) -> int:
    import sqlite3

    db_path = rig_dir / "queue.db"
    if not db_path.is_file():
        print(f"[ERROR] queue.db not found in {rig_dir}", file=sys.stderr)
        return 1
    with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT id, title, status, claimed_by, parent_id, team, tags FROM tasks WHERE id = ?", (task_id,)).fetchone()
    if row is None:
        print(f"[ERROR] task not found: {task_id}", file=sys.stderr)
        return 1
    if not getattr(args, "allow_personal", False) and _is_private_scope_task_row(row["team"], row["tags"]):
        print("Refusing personal-queue task without --allow-personal (airgap policy).", file=sys.stderr)
        return 1
    repo_root = rig_dir.resolve().parent
    packet: dict[str, Any] = {
        "task": {"id": row["id"], "title": _redact_sentinel_text(str(row["title"] or ""), repo_root), "status": row["status"], "claimed_by": row["claimed_by"], "parent_id": row["parent_id"]},
        "claimed_paths": _load_refocus_claimed_paths(rig_dir, str(row["id"])),
        "active_traps": _load_refocus_active_traps(rig_dir),
        "last_audit_hash": _load_refocus_last_audit_hash(rig_dir, str(row["id"])),
        "head_commit": _read_refocus_head_commit(rig_dir, bool(getattr(args, "no_git", False))),
    }
    print(json.dumps(packet, indent=2) if getattr(args, "json", False) else _format_refocus_task_text(packet))
    return 0


def _run_refocus_stateless_cli(args: argparse.Namespace) -> int:
    """Execute `stigmerig refocus` on the stateless read-only path."""
    target_rig: Optional[Path] = None
    try:
        _validate_cli_args(args)
        target_rig = _raw_rig_dir_light(args.rig_dir)
        task_id = getattr(args, "task", None)
        if task_id:
            return _run_refocus_task_packet(args, target_rig, str(task_id))
        rig_dir, active_tasks = _query_active_tasks_ro(
            target_rig, getattr(args, "team", None), allow_personal=bool(getattr(args, "allow_personal", False))
        )
        return _render_refocus(args, rig_dir, active_tasks)
    except Exception as exc:
        if not _is_expected_cli_error(exc):
            raise
        print(f"[ERROR] {_format_cli_error(exc, target_rig)}", file=sys.stderr)
        return 1


def _run_refocus_cli(args: argparse.Namespace, rig: Any) -> int:
    """Execute `stigmerig refocus` to emit a compact intent anchor after compaction."""
    task_id = getattr(args, "task", None)
    if task_id:
        return _run_refocus_task_packet(args, rig.rig_dir, str(task_id))
    team_filter = getattr(args, "team", None)
    allow_pers = bool(getattr(args, "allow_personal", False))
    active_tasks = (
        rig.list_tasks(active_only=True, team=team_filter, allow_personal=allow_pers)
        if team_filter is not None
        else rig.list_tasks(active_only=True, allow_personal=allow_pers)
    )
    return _render_refocus(args, rig.rig_dir, active_tasks)


def _format_sqlite_error(msg: str, rig_dir: Optional[Path]) -> str:
    if rig_dir is not None and str(rig_dir) not in msg:
        msg = f"{msg} (rig: {rig_dir})"
    if any(s in msg.lower() for s in ("no such table", "table does not exist", "non-virtual base table")) and "stigmerig init" not in msg:
        msg = f"{msg}; run 'stigmerig init'"
    return msg


def _format_cli_error(exc: BaseException, rig_dir: Optional[Path]) -> str:
    msg = (exc.args[0] if isinstance(exc, KeyError) and exc.args else str(exc)) or type(exc).__name__
    sub_mod = sys.modules.get("subprocess")
    if sub_mod is not None and isinstance(exc, sub_mod.CalledProcessError):
        detail = next((t for r in (exc.stderr, exc.output) if (t := (r.decode("utf-8", errors="replace") if isinstance(r, bytes) else (r or "")).strip())), "")
        return f"{msg}: {detail}" if detail and detail not in msg else msg
    sq_mod = sys.modules.get("sqlite3")
    if sq_mod is not None and isinstance(exc, sq_mod.DatabaseError):
        return _format_sqlite_error(msg, rig_dir)
    return msg


def _resolve_review_diff_metrics(args: Any, rig_dir: Path) -> Optional[dict[str, int]]:
    if not getattr(args, "diffstat", None):
        return _detect_git_diff_metrics(rig_dir, args.id)
    from stigmerig.db import parse_diffstat_metrics

    try:
        return parse_diffstat_metrics(args.diffstat)
    except ValueError:
        return None


def _build_review_success_payload(
    args: Any,
    rig: Any,
    msg: str,
    review_diff_metrics: Any,
    merged_touched: list[str],
) -> dict[str, Any]:
    """Assemble JSON output payload (including review_card) for `stigmerig task review`."""
    from stigmerig.cli_dispatch import build_cli_review_card

    has_ev = bool(getattr(args, "evidence", None))
    has_ver = bool((getattr(args, "verification_cmd", None) or "").strip())
    rev_res: dict[str, Any] = {
        "ok": True,
        "task_id": args.id,
        "message": msg,
        "readiness": {
            "has_diff_metrics": review_diff_metrics is not None,
            "has_touched_files": bool(merged_touched),
            "has_verification_cmd": has_ver,
            "has_evidence": has_ev,
        },
        "review_card": build_cli_review_card(
            rig, args.id, summary=args.summary, diff_metrics=review_diff_metrics, has_evidence=has_ev, has_verification=has_ver
        ),
    }
    if friction_notes := getattr(args, "friction_notes", None):
        if friction_count := rig.record_friction(args.id, args.agent, "review", friction_notes):
            rev_res["friction_recorded"] = friction_count
    return rev_res


def _handle_task_review_and_approve(args: Any, rig: Any) -> int:
    """Execute `stigmerig task review` and `stigmerig task approve` commands."""
    from stigmerig.cli_dispatch import build_closure_receipt_from_args, record_usage_from_args

    merged_touched = list(dict.fromkeys([*(getattr(args, "touched_paths", None) or ()), *_detect_git_touched_paths(rig.rig_dir, args.id)]))
    receipt = build_closure_receipt_from_args(args, rig.rig_dir)
    if args.subcommand == "review":
        from stigmerig.safe_io import is_sentinel_guarded_path, redact_sentinel_text_in_repo

        repo_root = rig.rig_dir.resolve().parent
        safe_summary = redact_sentinel_text_in_repo(str(args.summary or ""), repo_root)
        safe_touched = ["[REDACTED_SENTINEL_PATH]" if is_sentinel_guarded_path(p, repo_root) else p for p in merged_touched]
        review_diff_metrics = _resolve_review_diff_metrics(args, rig.rig_dir)
        waiver_arg = (
            {"target": args.health_waiver, "reason": args.waiver_reason, "payback_title": args.waiver_payback}
            if getattr(args, "health_waiver", None) is not None
            else None
        )
        ok, msg = rig.submit_for_review(
            task_id=args.id, agent=args.agent, summary=safe_summary, verification_cmd=args.verification_cmd,
            diffstat=args.diffstat, evidence_paths=args.evidence, model_id=args.model,
            diff_metrics=review_diff_metrics, touched_paths=safe_touched or None,
            check_code_health=bool(getattr(args, "check_code_health", False)), health_waiver=waiver_arg,
            receipt=receipt,
        )
        if not ok:
            print(f"[ERROR] Failed to submit task {args.id} for review: {msg}", file=sys.stderr)
            return 1
        args.summary = safe_summary
        payload_out = _build_review_success_payload(args, rig, msg, review_diff_metrics, safe_touched)
        if usage_rec := record_usage_from_args(rig, args, "review", args.agent):
            payload_out["usage_recorded"] = usage_rec
        print(json.dumps(payload_out, indent=2))
        return 0

    fu_ids: list[str] = []
    ok, msg = rig.approve_review(
        task_id=args.id, verifier=args.verifier, session_id=args.session_id, evidence_paths=args.evidence,
        touched_paths=merged_touched or None, model_id=args.model, follow_ups=getattr(args, "follow_ups", None),
        follow_up_ids_out=fu_ids, check_code_health=bool(getattr(args, "check_code_health", False)),
        approve_health_waiver=bool(getattr(args, "approve_health_waiver", False)),
        receipt=receipt,
    )
    if not ok:
        print(f"[ERROR] Failed to approve task {args.id}: {msg}", file=sys.stderr)
        return 1
    res: dict[str, Any] = {"ok": True, "task_id": args.id, "message": msg, "next_workflow_step": rig.get_next_workflow_step(args.id)}
    if fu_ids:
        res["follow_up_ids"] = fu_ids
    if usage_rec := record_usage_from_args(rig, args, "approve", args.verifier):
        res["usage_recorded"] = usage_rec
    print(json.dumps(res, indent=2))
    return 0


def _resolve_worktree_repo_root(args: argparse.Namespace, rig: Any) -> Path:
    from stigmerig.wave import get_git_repo_root

    ws_cwd = next((p for p in (rig.rig_dir.parent, *rig.rig_dir.parents) if p.is_dir()), Path.cwd())
    probe_cwd = rig.rig_dir if rig.rig_dir.is_dir() else ws_cwd
    explicit_rig = args.rig_dir is not None or os.environ.get("STIGMERIG_ROOT") is not None
    repo_root = None if not explicit_rig and not get_git_repo_root(Path.cwd()) else get_git_repo_root(probe_cwd)
    if not repo_root:
        raise RuntimeError(f"Not inside a git repository: {ws_cwd}")
    return repo_root


def _is_expected_cli_error(exc: BaseException) -> bool:
    if isinstance(exc, (PermissionError, KeyError, ValueError, OverflowError, FileNotFoundError, OSError, RuntimeError)):
        return True
    sub_mod = sys.modules.get("subprocess")
    if sub_mod is not None and isinstance(exc, sub_mod.CalledProcessError):
        return True
    sq_mod = sys.modules.get("sqlite3")
    if sq_mod is not None and isinstance(exc, (sq_mod.OperationalError, sq_mod.IntegrityError, sq_mod.DatabaseError)):
        return True
    return False


def _require_initialized_dbs(args: Any, rig: Any) -> None:
    from stigmerig.db_helpers import _has_rig_reparse_link

    raw_rig = getattr(rig, "_raw_rig_dir", rig.rig_dir)
    if _has_rig_reparse_link(raw_rig):
        raise PermissionError(f"Refusing symlink or junction rig directory: {getattr(rig, '_input_rig_dir', raw_rig)}")
    if args.command == "telemetry" and getattr(args, "subcommand", None) == "bundle":
        return
    if missing_dbs := [n for n, p in (("queue.db", rig.queue_db_path), ("audit.db", rig.audit_db_path)) if not p.is_file()]:
        raise FileNotFoundError(f"Uninitialized StigmeRig directory {rig.rig_dir} (missing {', '.join(missing_dbs)}); Fix: run 'stigmerig init'")


def _handle_cli_exception(exc: Exception, args: Any, rig: Optional[Any]) -> int:
    if not _is_expected_cli_error(exc):
        raise exc
    sq_mod = sys.modules.get("sqlite3")
    is_db_err = sq_mod is not None and isinstance(exc, sq_mod.DatabaseError)
    db_override = args.path if args.command == "init" and getattr(args, "path", None) is not None else getattr(args, "rig_dir", None)
    target_rig = (rig.rig_dir if rig is not None else _resolve_rig_dir_light(db_override)) if is_db_err else None
    print(f"[ERROR] {_format_cli_error(exc, target_rig)}", file=sys.stderr)
    return 1


def _build_main_helpers(repo_root: Optional[Path]) -> dict[str, Any]:
    return {
        "repo_root": repo_root,
        "prune_worktrees": _prune_worktrees,
        "write_output": _write_output,
        "detect_diff_metrics": _detect_git_diff_metrics,
        "detect_touched_paths": _detect_git_touched_paths,
        "handle_review_approve": _handle_task_review_and_approve,
        "run_telemetry": _run_telemetry_cli,
        "run_refocus": _run_refocus_cli,
    }


_HELP_CMDS: tuple[tuple[str, str], ...] = (
    ("init", "Initialize coordination state directory"),
    ("task", "Manage task lifecycle"),
    ("audit", "Manage WORM hash-chain audit log"),
    ("nist", "Alias for NIST AI compliance report commands"),
    ("board", "Sync Task_Board.md"),
    ("telemetry", "Export telemetry and sequence diagrams"),
    ("worktree", "Manage isolated git worktrees"),
    ("traps", "Scan, seed, verify, and manage polyglot trap invariants"),
    ("health", "Polyglot unit health, clone, and topology checks"),
    ("secrets", "Scan files and staged diffs for credential leaks"),
    ("checkpoint", "Create or safely restore pre-wave checkpoints"),
    ("plan", "Parse markdown plans, check WIP caps, and advance rolling waves"),
    ("guide", "Show on-demand CLI capabilities and rig.json policy"),
    ("install", "Scan clients and install or check bundled StigmeRig skills"),
    ("ui", "Serve or manage the local StigmeRig Kanban UI"),
    ("refocus", "Print a compact post-compaction intent anchor"),
    ("doctor", "Run read-only 4-chunk Cowan health triage"),
    ("mcp", "Run native stdio MCP server"),
    ("gate", "Run unified secrets, traps, health, test-lock, and Red-First receipt gate"),
    ("policy", "Validate, preview, explain, simulate, or safely apply rig.json policy profiles"),
    ("version", "Check, compute, and deterministically bump versions"),
    ("escalation", "Inspect, resolve, promote, simulate, and export escalation precedents"),
    ("pushback", "Run deterministic preflight pushback tripwires"),
    ("press", "Render Post, Journal, and Front Page progress digests"),
    ("hook", "Evaluate pre-tool security and test-lock guard"),
)
_HELP_CHOICES = ",".join(name for name, _ in _HELP_CMDS)
_TOP_LEVEL_HELP = (
    f"usage: stigmerig [-h] [--rig-dir RIG_DIR]\n                 {{{_HELP_CHOICES}}} ...\n\n"
    "Sovereign local-first multi-agent stigmergy coordination engine\n\n"
    f"positional arguments:\n  {{{_HELP_CHOICES}}}\n"
    + "".join(f"    {n:<20}{d}\n" for n, d in _HELP_CMDS)
    + "\noptions:\n  -h, --help            show this help message and exit\n"
    "  --rig-dir RIG_DIR     Path to .stigmerig state directory (defaults to $STIGMERIG_ROOT or .stigmerig)\n\n"
    "Command Tiers:\n  Daily Loop:         task, plan, board, refocus, guide\n"
    "  Quality & Security: gate, traps, secrets, health, pushback, hook\n"
    "  Oversight & Release: audit, nist, telemetry, press, version\n"
    "  Governance & Admin: init, doctor, policy, escalation, checkpoint, worktree, install, mcp, ui\n"
)


def _run_task_claim_with_paths(args: Any, rig: Any) -> int:
    """Execute `task claim` when advisory `--paths` leases are provided."""
    from stigmerig.cli_dispatch import _claim_failure_detail
    from stigmerig.db_templates import resolve_execution_contract
    from stigmerig.traps_config import load_rig_config

    if bool(getattr(args, "next", False)):
        raise ValueError("Cannot combine --paths with --next")
    if args.id is None:
        raise ValueError("Specify --id <ID> or --next")
    ok = rig.claim_task(
        task_id=args.id,
        agent=args.agent,
        ttl_seconds=args.ttl,
        ignore_backpressure=args.force_backpressure,
        claimed_paths=args.paths,
    )
    if not ok:
        err_code, reason = _claim_failure_detail(rig, args.id, args.agent, ignore_backpressure=args.force_backpressure)
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "task_id": args.id, "error_code": err_code, "reason": reason}, indent=2))
        else:
            print(f"[ERROR] Failed to claim task {args.id}: {reason}", file=sys.stderr)
        return 1
    norm_paths = rig.normalize_claimed_paths(args.paths) or []
    warnings = rig.find_overlapping_claimed_paths(args.id, norm_paths)
    contract = resolve_execution_contract(load_rig_config(rig.rig_dir).get("execution_contract"), for_scaffold=False)
    if getattr(args, "json", False):
        claimed = rig.get_task(args.id) or {}
        payload: dict[str, Any] = {
            "ok": True,
            "task_id": args.id,
            "claimed_by": args.agent,
            "lease_until": claimed.get("lease_until"),
            "context_path": claimed.get("context_path"),
            "claimed_paths": norm_paths,
        }
        if contract is not None:
            payload["execution_contract"] = list(contract)
        if warnings:
            payload["warnings"] = warnings
        print(json.dumps(payload, indent=2))
    else:
        print(f"Task {args.id} claimed by {args.agent}")
        for line in (contract or ()):
            print(f"- {line}")
        for warn in warnings:
            print(f"[WARN] {warn}", file=sys.stderr)
    return 0


def _run_python_main_inner(raw_argv: Sequence[str], argv: Optional[Sequence[str]]) -> int:
    """Execute the pure-Python CLI path after engine dispatch."""
    if raw_argv in (["--help"], ["-h"]):
        sys.stdout.write(_TOP_LEVEL_HELP)
        raise SystemExit(0)
    from stigmerig import cli_dispatch
    args = cli_dispatch.try_fast_stateless_argv(raw_argv)
    parser: Any = None
    if args is None:
        fast_cmd = cli_dispatch.extract_fast_command(raw_argv)
        parser = cli_dispatch.build_single_stateless_parser(fast_cmd) if fast_cmd else build_parser()
        args = parser.parse_args(argv)
    rig: Optional[Any] = None
    try:
        if (early_rc := _dispatch_stateless_cli(args, parser)) is not None:
            return early_rc
        _validate_cli_args(args)
        db_dir = args.path if args.command == "init" and args.path is not None else args.rig_dir
        rig = StigmeRigDB(rig_dir=db_dir)
        if args.command == "init":
            return _run_init_cli(args, rig)
        repo_root = _resolve_worktree_repo_root(args, rig) if args.command == "worktree" else None
        _require_initialized_dbs(args, rig)
        if args.command == "task" and args.subcommand == "claim" and getattr(args, "paths", None) is not None:
            return _run_task_claim_with_paths(args, rig)
        return cli_dispatch.dispatch_stateful_command(args, rig, _build_main_helpers(repo_root))
    except Exception as exc:
        return _handle_cli_exception(exc, args, rig)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI main execution routine with STIGMERIG_ENGINE dispatch (Rust default)."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    engine_env = os.environ.get("STIGMERIG_ENGINE", "").strip().lower()
    if engine_env != "python":
        from stigmerig.engine_router import dispatch_rust_or_python

        routed = dispatch_rust_or_python(raw_argv, lambda: _run_python_main_inner(raw_argv, argv))
        if routed is not None:
            return routed
    return _run_python_main_inner(raw_argv, argv)


if __name__ == "__main__":
    sys.exit(main())
