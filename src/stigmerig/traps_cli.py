"""CLI argument parsing, validation, and command handlers for `stigmerig traps`."""

from __future__ import annotations

from stigmerig.result_types import log_suppressed_error

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from stigmerig.traps_config import _load_traps_rig_defaults
from stigmerig.traps_packs import OPT_IN_TRAP_PACKS, STARTER_TRAP_PACKS


import stigmerig.traps_engine as _eng

def _traps_mod():
    return _eng


def _resolve_default_registry_path(
    args: argparse.Namespace,
    rig_dir: Optional[Path],
) -> Path:
    """Resolve explicit --registry or fall back to rig.json traps.registry_path / default."""
    raw_registry = getattr(args, "registry", None)
    if raw_registry is not None:
        return _traps_mod()._resolve_validated_registry_path(raw_registry, rig_dir)
    defaults = _load_traps_rig_defaults(rig_dir)
    if defaults["registry_path"] is not None:
        return defaults["registry_path"]
    return _traps_mod()._resolve_validated_registry_path(None, rig_dir)

def _validate_receipt_file_arg(args: argparse.Namespace, rig_dir: Optional[Path] = None) -> None:
    """Validate --file receipt path argument upfront before CLI dispatch."""
    raw_file = getattr(args, "file", None)
    if not isinstance(raw_file, str) or not raw_file.strip() or "\x00" in raw_file or any(not c.isprintable() for c in raw_file):
        raise ValueError("--file must be a non-empty printable path")
    safe_ancs = _traps_mod()._safe_ancestor_roots(rig_dir)
    cand, abs_cand = Path(raw_file), Path(os.path.abspath(raw_file))
    if (
        _traps_mod()._is_link_or_junction(cand)
        or _traps_mod()._is_link_or_junction(abs_cand)
        or any(_traps_mod()._is_link_or_junction(anc) for anc in (*cand.parents, *abs_cand.parents) if anc not in safe_ancs)
        or any(_traps_mod()._bad_trap_path_part(part) for part in (*cand.parts, *abs_cand.parts))
    ):
        raise ValueError(f"Receipt path '{raw_file}' is denied or traverses a symlink")

def _validate_trap_scan_paths(
    raw_paths: Sequence[Any],
    rig_dir: Optional[Path],
    *,
    fail_on_airgap: bool = False,
) -> None:
    """Validate explicit trap scan/freshness target paths against symlinks, airgap, and .git/.env."""
    from stigmerig.safe_io import has_sentinel_ancestor

    safe_ancs = _traps_mod()._safe_ancestor_roots(rig_dir)
    for raw_p in raw_paths:
        s_path = str(os.fspath(raw_p))
        if not s_path.strip() or "\x00" in s_path or any(not c.isprintable() for c in s_path):
            raise ValueError("scan path must not be empty, whitespace, or contain control characters")
        cand, abs_cand = Path(s_path), Path(os.path.abspath(s_path))
        if _traps_mod()._is_link_or_junction(cand) or _traps_mod()._is_link_or_junction(abs_cand):
            raise ValueError(f"Scan path '{s_path}' must not be a symlink or junction")
        if any(_traps_mod()._is_link_or_junction(anc) for anc in (*cand.parents, *abs_cand.parents) if anc not in safe_ancs):
            raise ValueError(f"Scan path '{s_path}' must not traverse a symlink or junction")
        if any(_traps_mod()._bad_trap_path_part(part) for part in (*cand.parts, *abs_cand.parts)):
            raise ValueError(f"Scan path '{s_path}' must not target '.git' or '.env' paths")
        if fail_on_airgap:
            if any(part.casefold() in ("restricted", "personal", "do_not_read_unless_requested.md") for part in (*cand.parts, *abs_cand.parts)):
                raise ValueError("Scan path blocked by airgap sentinel: [REDACTED_SENTINEL_PATH]")
            stop_root = rig_dir.parent.resolve() if rig_dir is not None else None
            if cand.exists() and has_sentinel_ancestor(cand, stop_root=stop_root):
                raise ValueError("Scan path blocked by airgap sentinel: [REDACTED_SENTINEL_PATH]")

def _validate_traps_text_and_glob_args(args: argparse.Namespace) -> None:
    for text_field in ("pattern", "positive_fixture", "negative_fixture", "remediation", "forbidden", "domain", "source_trace"):
        val = getattr(args, text_field, None)
        if val is not None and not str(val).strip():
            raise ValueError(f"--{text_field.replace('_', '-')} must not be empty or whitespace")
    target_globs = getattr(args, "target_globs", None)
    if target_globs is not None and (not target_globs or any(not str(g).strip() for g in target_globs)):
        raise ValueError("--target-globs must not be empty or contain whitespace-only entries")


class _ConflictingFlagsError(ValueError):
    """Raised when mutually exclusive CLI flags are combined (exit code 2)."""


def _validate_scan_subcommand_args(
    args: argparse.Namespace,
    scan_paths_arg: Sequence[Any],
    root_arg: Any,
    rig_dir: Optional[Path],
) -> None:
    """Validate `traps scan` flag conflicts and baseline paths."""
    if getattr(args, "staged", False) and scan_paths_arg and root_arg is None:
        raise ValueError("--staged cannot be combined with explicit scan paths")
    raw_write, raw_base = getattr(args, "write_baseline", None), getattr(args, "baseline", None)
    if raw_write is not None and raw_base is not None:
        raise ValueError("--write-baseline and --baseline cannot be used together")
    for p_arg in (raw_write, raw_base):
        if p_arg is not None:
            _traps_mod()._resolve_validated_registry_path(p_arg, rig_dir)


def _validate_scan_or_freshness_args(args: argparse.Namespace, subcommand: str, rig_dir: Optional[Path]) -> None:
    root_arg = getattr(args, "root", None)
    if root_arg is not None:
        _validate_trap_scan_paths([root_arg], rig_dir, fail_on_airgap=True)
    scan_paths_arg = getattr(args, "paths", None) or []
    _validate_trap_scan_paths(scan_paths_arg, rig_dir, fail_on_airgap=False)
    if subcommand == "scan":
        _validate_scan_subcommand_args(args, scan_paths_arg, root_arg, rig_dir)
        return
    raw_targets_json = getattr(args, "targets_json", None)
    if raw_targets_json is not None:
        _traps_mod()._resolve_validated_registry_path(raw_targets_json, rig_dir)
    stale_days = getattr(args, "stale_days", None)
    if stale_days is not None and (isinstance(stale_days, bool) or not isinstance(stale_days, int) or stale_days < 1):
        raise ValueError("--stale-days must be a positive integer")


def _validate_verify_references_args(args: argparse.Namespace, rig_dir: Optional[Path] = None) -> None:
    """Validate `traps verify-references` path and TTL CLI arguments upfront."""
    _validate_receipt_file_arg(args, rig_dir)
    raw_file = str(getattr(args, "file", ""))
    _validate_trap_scan_paths([raw_file], rig_dir, fail_on_airgap=True)
    raw_cache = getattr(args, "shared_cache_dir", None)
    if raw_cache is not None:
        _validate_trap_scan_paths([raw_cache], rig_dir, fail_on_airgap=True)
    max_age = getattr(args, "max_age_days", None)
    if max_age is not None and (isinstance(max_age, bool) or not isinstance(max_age, int) or max_age < 1):
        raise ValueError("--max-age-days must be a positive integer")


def validate_traps_cli_args(args: argparse.Namespace, rig_dir: Optional[Path] = None) -> Path:
    """Validate `stigmerig traps` CLI arguments before touching disk or state."""
    reg_path = _resolve_default_registry_path(args, rig_dir)
    _validate_traps_text_and_glob_args(args)
    subcommand = getattr(args, "subcommand", None)
    if subcommand == "verify-receipt":
        _validate_receipt_file_arg(args, rig_dir)
    elif subcommand == "verify-references":
        _validate_verify_references_args(args, rig_dir)
    elif subcommand in ("scan", "freshness"):
        _validate_scan_or_freshness_args(args, subcommand, rig_dir)
    return reg_path

def _add_specs(parser: Any, specs: Sequence[Tuple[Tuple[str, ...], Dict[str, Any]]]) -> None:
    for flags, opts in specs:
        parser.add_argument(*flags, **opts)


def _add_verify_references_parser(traps_sub: Any) -> None:
    """Register `traps verify-references` subparser."""
    _add_specs(traps_sub.add_parser("verify-references", help="Validate a reference_digest.json evidence manifest"), (
        (("--file",), {"required": True, "help": "Path to reference_digest.json"}),
        (("--manifest-only",), {"action": "store_true", "dest": "manifest_only", "help": "Validate schema/hashes without requiring binaries on disk"}),
        (("--max-age-days",), {"type": int, "default": None, "dest": "max_age_days", "help": "Staleness TTL in days (default: rig.json or 90)"}),
        (("--strict-ttl",), {"action": "store_true", "dest": "strict_ttl", "help": "Exit 1 if reference digest exceeds TTL"}),
        (("--shared-cache-dir",), {"default": None, "dest": "shared_cache_dir", "help": "Optional shared reference binary cache directory"}),
        (("--json",), {"action": "store_true", "help": "Emit structured JSON validation result"}),
    ))


def _add_freshness_and_receipt_parsers(traps_sub: Any) -> None:
    """Register `traps freshness`, `traps verify-receipt`, and `traps verify-references` subparsers."""
    _add_specs(traps_sub.add_parser("freshness", help="Check annotation expiration and stale tracked files"), (
        (("paths",), {"nargs": "*", "default": None, "help": "Files or directories to check (defaults to repo root)"}),
        (("--targets-json",), {"default": None, "dest": "targets_json", "help": "Platform targets / freshness override JSON"}),
        (("--stale-days",), {"type": int, "default": None, "dest": "stale_days", "help": "Stale tracked file threshold in days"}),
        (("--fail-on-expired",), {"action": "store_true", "dest": "fail_on_expired", "help": "Exit 1 on expired annotations"}),
        (("--json",), {"action": "store_true", "help": "Emit structured JSON freshness report"}),
    ))
    _add_specs(traps_sub.add_parser("verify-receipt", help="Validate a Hunter-Verifier AppSec receipt JSON file"), (
        (("--file",), {"required": True, "help": "Path to Hunter-Verifier receipt JSON"}),
        (("--json",), {"action": "store_true", "help": "Emit structured JSON validation result"}),
    ))
    _add_verify_references_parser(traps_sub)


def _add_scan_parser(traps_sub: Any) -> None:
    """Register `stigmerig traps scan` subparser with --full and baseline flags."""
    _add_specs(traps_sub.add_parser("scan", help="Scan polyglot source files against active trap invariants"), (
        (("paths",), {"nargs": "*", "default": None, "help": "Files or directories to scan (defaults to '.')"}),
        (("--root",), {"default": None, "dest": "root", "help": "Root directory to scan ahead of positional paths"}),
        (("--registry",), {"default": None, "help": "Path to trap registry JSON (defaults to <rig_dir>/traps.json)"}),
        (("--include-candidates",), {"action": "store_true", "help": "Include candidate traps alongside promoted traps"}),
        (("--json",), {"action": "store_true", "help": "Emit structured JSON scan report"}),
        (("--write-baseline",), {"default": None, "dest": "write_baseline", "help": "Write violation fingerprints baseline JSON"}),
        (("--baseline",), {"default": None, "dest": "baseline", "help": "Suppress recorded baseline violation counts"}),
        (("--staged",), {"action": "store_true", "default": False, "help": "Scan only git-staged files"}),
        (("--full",), {"action": "store_true", "default": False, "help": "Force uncached full-tree scan"}),
    ))


def _add_verify_and_seed_parsers(traps_sub: Any) -> None:
    _add_specs(traps_sub.add_parser("verify", help="Verify trap regexes, positive/negative fixtures, and promoted remediations"), (
        (("--registry",), {"default": None, "help": "Path to trap registry JSON (defaults to <rig_dir>/traps.json)"}),
        (("--include-candidates",), {"action": "store_true", "help": "Verify candidate traps alongside promoted traps"}),
        (("--strict-dfa",), {"action": "store_true", "dest": "strict_dfa", "help": "Reject lookarounds/backrefs outside allowlist"}),
        (("--json",), {"action": "store_true", "help": "Emit structured JSON verification report"}),
    ))
    _add_specs(traps_sub.add_parser("seed", help="Seed opt-in polyglot starter trap packs"), (
        (("--pack",), {"required": True, "choices": [*STARTER_TRAP_PACKS.keys(), *OPT_IN_TRAP_PACKS.keys(), "all"], "help": "Starter pack"}),
        (("--status",), {"choices": ["candidate", "promoted"], "default": "promoted", "help": "Lifecycle status for seeded traps"}),
        (("--registry",), {"default": None, "help": "Path to trap registry JSON (defaults to <rig_dir>/traps.json)"}),
        (("--json",), {"action": "store_true", "help": "Emit structured JSON seed report"}),
    ))


def _add_register_parser(traps_sub: Any) -> None:
    _add_specs(traps_sub.add_parser("register", help="Register a codified trap invariant with positive and negative fixtures"), (
        (("--title",), {"required": True, "help": "Human-readable trap title"}),
        (("--pattern",), {"required": True, "help": "Trigger regex pattern (max 200 chars)"}),
        (("--positive-fixture",), {"required": True, "dest": "positive_fixture", "help": "Fixture that must match"}),
        (("--negative-fixture",), {"required": True, "dest": "negative_fixture", "help": "Fixture that must not match"}),
        (("--forbidden", "--reason"), {"dest": "forbidden", "default": None, "help": "Forbidden construct or rationale"}),
        (("--remediation",), {"default": None, "help": "Prescriptive root-cause remediation (>= 20 chars if promoted)"}),
        (("--domain",), {"default": "general", "help": "Domain identifier (default: general)"}),
        (("--source-trace",), {"default": "cli:manual", "dest": "source_trace", "help": "Lineage trace"}),
        (("--status",), {"choices": ["candidate", "promoted"], "default": "candidate", "help": "Lifecycle status"}),
        (("--target-globs",), {"nargs": "*", "default": None, "dest": "target_globs", "help": "POSIX glob scope"}),
        (("--match-mode",), {"choices": ["line", "multiline"], "default": "line", "dest": "match_mode", "help": "Match mode"}),
        (("--ignore-comments",), {"action": "store_true", "default": False, "dest": "ignore_comments", "help": "Mask comments"}),
        (("--id", "--trap-id"), {"dest": "id", "default": None, "help": "Explicit trap ID"}),
        (("--registry",), {"default": None, "help": "Path to trap registry JSON"}),
        (("--json",), {"action": "store_true", "help": "Emit structured JSON registration output"}),
    ))


def _add_promote_and_dismiss_parsers(traps_sub: Any) -> None:
    _add_specs(traps_sub.add_parser("promote", help="Promote a candidate trap invariant in-place while preserving provenance traces"), (
        (("--id", "--trap-id"), {"dest": "id", "required": True, "help": "Trap ID to promote"}),
        (("--registry",), {"default": None, "help": "Path to trap registry JSON"}),
        (("--pattern",), {"default": None, "help": "Source-code regex pattern"}),
        (("--positive-fixture",), {"default": None, "dest": "positive_fixture", "help": "Positive fixture text"}),
        (("--negative-fixture",), {"default": None, "dest": "negative_fixture", "help": "Negative fixture text"}),
        (("--remediation",), {"default": None, "help": "Prescriptive root-cause remediation (>= 20 chars)"}),
        (("--forbidden", "--reason"), {"dest": "forbidden", "default": None, "help": "Updated forbidden rationale"}),
        (("--domain",), {"default": None, "help": "Optional domain identifier"}),
        (("--title",), {"default": None, "help": "Optional updated trap title"}),
        (("--target-globs",), {"nargs": "*", "default": None, "dest": "target_globs", "help": "Optional POSIX globs"}),
        (("--match-mode",), {"choices": ["line", "multiline"], "default": None, "dest": "match_mode", "help": "Match mode"}),
        (("--json",), {"action": "store_true", "help": "Emit structured JSON promotion result"}),
    ))
    _add_specs(traps_sub.add_parser("dismiss", help="Dismiss a candidate or active trap invariant"), (
        (("--id", "--trap-id"), {"dest": "id", "required": True, "help": "Trap ID to dismiss"}),
        (("--reason",), {"default": None, "help": "Non-empty dismissal rationale (required)"}),
        (("--registry",), {"default": None, "help": "Path to trap registry JSON"}),
        (("--json",), {"action": "store_true", "help": "Emit structured JSON dismissal result"}),
    ))


def add_traps_parser(subparsers: Any) -> None:
    """Register `stigmerig traps` subcommands on the root CLI parser."""
    p_traps = subparsers.add_parser("traps", help="Scan, seed, verify, and manage polyglot trap invariants")
    traps_sub = p_traps.add_subparsers(dest="subcommand", required=True)
    _add_scan_parser(traps_sub)
    _add_verify_and_seed_parsers(traps_sub)
    _add_register_parser(traps_sub)
    _add_promote_and_dismiss_parsers(traps_sub)
    _add_freshness_and_receipt_parsers(traps_sub)

def _entry_lacks_code_fixtures(reg_path: Path, trap_id: str) -> bool:
    """Return True if trap_id exists in reg_path without prior positive/negative fixtures."""
    if not reg_path.exists():
        return False
    with _traps_mod().trap_file_lock(reg_path):
        data = _traps_mod()._read_registry_unlocked(reg_path)
    clean_id = trap_id.strip()
    for entry in data.get("traps", []):
        if isinstance(entry, dict) and _traps_mod()._extract_trap_id(entry) == clean_id:
            fixtures = entry.get("fixtures")
            if not isinstance(fixtures, dict):
                return True
            return not (str(fixtures.get("positive") or "") and str(fixtures.get("negative") or ""))
    return False

def _violation_rel_posix(file_path_str: str, repo_root: Optional[Path]) -> str:
    """Return a normalized POSIX relative path for baseline fingerprinting."""
    f_path = Path(file_path_str)
    try:
        resolved = f_path.resolve()
    except OSError:
        resolved = f_path

    candidates: List[Path] = []
    if repo_root is not None:
        try:
            candidates.append(repo_root.resolve())
        except OSError:
            candidates.append(repo_root)
    try:
        candidates.append(Path.cwd().resolve())
    except OSError as exc:
        log_suppressed_error("traps_cli.cwd_resolve", exc)

    for anchor in candidates:
        try:
            return resolved.relative_to(anchor).as_posix()
        except ValueError:
            continue
    return PurePosixPath(f_path.as_posix()).as_posix()

def _violation_fingerprint(
    violation: Mapping[str, Any],
    repo_root: Optional[Path],
) -> Tuple[str, str, str]:
    """Compute `(posix_rel_path, trap_id, sha256(snippet))` for a trap violation."""
    rel_posix = _violation_rel_posix(str(violation.get("file") or ""), repo_root)
    trap_id = str(violation.get("trap_id") or "")
    snippet = str(violation.get("snippet") or "")
    digest = hashlib.sha256(snippet.encode("utf-8")).hexdigest()
    return (rel_posix, trap_id, digest)

def _write_traps_baseline(
    baseline_path: Path,
    fingerprinted: Sequence[Tuple[Dict[str, Any], Tuple[str, str, str]]],
) -> Dict[str, Any]:
    """Write multiset violation fingerprint counts as sorted JSON atomically."""
    counts: Dict[Tuple[str, str, str], int] = {}
    for _, fp in fingerprinted:
        counts[fp] = counts.get(fp, 0) + 1

    entries = [
        {
            "count": count,
            "file": fp[0],
            "snippet_sha256": fp[2],
            "trap_id": fp[1],
        }
        for fp, count in sorted(counts.items())
    ]
    payload: Dict[str, Any] = {
        "entries": entries,
        "version": "1.0.0",
    }
    _traps_mod()._atomic_write_text(baseline_path, json.dumps(payload, indent=2, sort_keys=True) + "\n")
    return payload

def _load_traps_baseline(baseline_path: Path) -> Dict[Tuple[str, str, str], int]:
    """Load multiset violation fingerprint counts from a baseline JSON file."""
    from stigmerig.safe_io import read_regular_nonlink_json

    raw = read_regular_nonlink_json(baseline_path)
    if not isinstance(raw, dict) or not isinstance(raw.get("entries"), list):
        raise ValueError(f"Invalid trap baseline structure in {baseline_path}: expected 'entries' list")

    counts: Dict[Tuple[str, str, str], int] = {}
    for entry in raw["entries"]:
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid baseline entry in {baseline_path}: expected object")
        rel_file = entry.get("file")
        trap_id = entry.get("trap_id")
        snippet_sha = entry.get("snippet_sha256")
        count_val = entry.get("count")
        if (
            not isinstance(rel_file, str)
            or not isinstance(trap_id, str)
            or not isinstance(snippet_sha, str)
            or not isinstance(count_val, int)
            or isinstance(count_val, bool)
            or count_val < 0
        ):
            raise ValueError(f"Invalid baseline entry fields in {baseline_path}")
        fp = (rel_file, trap_id, snippet_sha)
        counts[fp] = counts.get(fp, 0) + count_val
    return counts

def _resolve_ws_root(rig_dir: Optional[Path]) -> Optional[Path]:
    """Return resolved workspace root (rig_dir.parent) when available."""
    if rig_dir is None:
        return None
    try:
        if rig_dir.parent.exists():
            return rig_dir.parent.resolve()
    except OSError:
        return None
    return None

def _resolve_existing_default_targets(
    rig_scan: Mapping[str, Any],
    ws_root: Optional[Path],
) -> List[str]:
    """Resolve existing rig.json scan.default_targets relative to ws_root or cwd."""
    default_targets = rig_scan.get("default_targets") or ()
    if not default_targets:
        return []
    anchor = ws_root if ws_root is not None else Path.cwd()
    existing: List[str] = []
    for raw_t in default_targets:
        cand = Path(raw_t)
        if not cand.is_absolute():
            cand = anchor / cand
        if cand.exists():
            existing.append(str(cand))
    return existing

def _load_merged_traps(
    discovered_regs: Sequence[Path],
    include_candidates: bool,
) -> List[Dict[str, Any]]:
    """Load traps across registries in order, deduplicating by trap ID."""
    merged_by_id: Dict[str, Dict[str, Any]] = {}
    ordered_traps: List[Dict[str, Any]] = []
    for r_path in discovered_regs:
        _traps_mod()._read_registry_unlocked(r_path)
        for item in _traps_mod().load_promoted_traps(r_path, include_candidates=include_candidates):
            tid = str(item.get("trap_id") or item.get("id") or "")
            if tid and tid in merged_by_id:
                idx = ordered_traps.index(merged_by_id[tid])
                ordered_traps[idx] = item
                merged_by_id[tid] = item
            else:
                if tid:
                    merged_by_id[tid] = item
                ordered_traps.append(item)
    return ordered_traps

def _resolve_scan_eff_root(target_p: Path, ws_root: Optional[Path]) -> Optional[Path]:
    """Determine repo_root anchor for a single scan target path."""
    try:
        resolved_p = target_p.resolve()
    except OSError:
        resolved_p = target_p
    if ws_root is not None and resolved_p.is_relative_to(ws_root):
        return ws_root
    if target_p.is_dir():
        return resolved_p
    return None

def _collect_git_staged_paths(ws_root: Optional[Path]) -> List[str]:
    """Return existing scannable repo-relative paths for staged files inside a git repository."""
    if ws_root is None:
        return []
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    try:
        top_proc = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(ws_root),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if top_proc.returncode != 0 or not top_proc.stdout.strip():
        return []
    git_root = Path(top_proc.stdout.strip()).resolve()
    try:
        diff_proc = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"],
            cwd=str(git_root),
            env=clean_env,
            capture_output=True,
            text=False,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    if diff_proc.returncode != 0:
        return []
    staged: List[str] = []
    for raw_bytes in diff_proc.stdout.split(b"\x00"):
        if not raw_bytes:
            continue
        rel = raw_bytes.decode("utf-8", errors="replace").strip().replace("\\", "/")
        if not rel:
            continue
        cand = git_root / rel
        if cand.is_file() and cand.suffix.lower() in _traps_mod().POLYGLOT_EXTENSIONS:
            staged.append(str(cand))
    return staged

def _build_scan_cache_opts(
    args: argparse.Namespace,
    rig_dir: Path,
    ws_root: Optional[Path],
    discovered_regs: Sequence[Path],
) -> Optional[Dict[str, Any]]:
    """Build fail-closed scan cache metadata unless bypassed by flags or missing rig."""
    if (
        getattr(args, "full", False)
        or getattr(args, "staged", False)
        or getattr(args, "write_baseline", None) is not None
        or getattr(args, "root", None) is not None
        or getattr(args, "paths", None)
        or ws_root is None
        or not rig_dir.is_dir()
    ):
        return None
    from stigmerig.traps_cache import compute_config_sha, compute_registry_sha

    return {
        "cache_path": rig_dir / "scan_cache.json",
        "registry_sha": compute_registry_sha(discovered_regs),
        "packs_key": f"cand={int(bool(getattr(args, 'include_candidates', False)))}",
        "config_sha": compute_config_sha(rig_dir),
    }


def _resolve_scan_targets(
    args: argparse.Namespace,
    rig_scan: Mapping[str, Any],
    ws_root: Optional[Path],
) -> Tuple[List[str], Sequence[str]]:
    """Resolve effective scan paths and relative prefix exclusions for traps scan."""
    if getattr(args, "staged", False):
        staged_targets = _collect_git_staged_paths(ws_root or Path.cwd())
        return staged_targets, rig_scan.get("exclude_rel_prefixes", ())
    root_arg = getattr(args, "root", None)
    explicit_paths = ([root_arg] if root_arg is not None else []) + list(getattr(args, "paths", None) or [])
    if getattr(args, "full", False) and not explicit_paths:
        return ["."], rig_scan.get("exclude_rel_prefixes", ())
    if explicit_paths:
        return explicit_paths, ()
    return (_resolve_existing_default_targets(rig_scan, ws_root) or ["."]), rig_scan.get("exclude_rel_prefixes", ())


def _discover_scan_registries(args: argparse.Namespace, rig_dir: Path, reg_path: Path, rig_defaults: Mapping[str, Any], ws_root: Optional[Path]) -> List[Path]:
    reg_override = rig_defaults.get("registry_path")
    if args.registry is not None:
        if not reg_path.exists():
            raise FileNotFoundError(f"Registry not found: {reg_path}")
        return [reg_path]
    if reg_override is not None and reg_override.exists():
        return [reg_override]
    return _traps_mod().discover_repo_trap_registries(ws_root, rig_dir)


def _run_traps_scan_with_rig(
    args: argparse.Namespace,
    rig_dir: Path,
    reg_path: Path,
    rig_defaults: Mapping[str, Any],
    excluded_scan_paths: Tuple[Path, ...] = (),
) -> Tuple[List[Path], List[Dict[str, Any]], int, List[Dict[str, Any]], List[Tuple[Dict[str, Any], Tuple[str, str, str]]]]:
    """Execute trap discovery and file scanning using rig.json defaults."""
    ws_root = _resolve_ws_root(rig_dir)
    discovered_regs = _discover_scan_registries(args, rig_dir, reg_path, rig_defaults, ws_root)
    traps = _load_merged_traps(discovered_regs, bool(args.include_candidates))
    rig_scan = rig_defaults.get("scan", {})
    raw_targets, eff_rel_prefixes = _resolve_scan_targets(args, rig_scan, ws_root)
    if getattr(args, "staged", False) and not raw_targets:
        return discovered_regs, traps, 0, [], []
    groups: Dict[Optional[Path], List[Path]] = {}
    for raw_target in raw_targets:
        target_p = Path(raw_target)
        if not target_p.exists() and not target_p.is_absolute() and ws_root is not None:
            ws_cand = ws_root / target_p
            if ws_cand.exists():
                target_p = ws_cand
        if not target_p.exists():
            raise FileNotFoundError(f"Scan path not found: {raw_target}")
        groups.setdefault(_resolve_scan_eff_root(target_p, ws_root), []).append(target_p)
    cache_opts = _build_scan_cache_opts(args, rig_dir, ws_root, discovered_regs) if len(groups) == 1 else None
    total_scanned = 0
    all_violations: List[Dict[str, Any]] = []
    fingerprinted: List[Tuple[Dict[str, Any], Tuple[str, str, str]]] = []
    for eff_root, grp_paths in groups.items():
        scanned_n, viols = _traps_mod().scan_paths_with_cache(
            grp_paths, traps,
            {
                "repo_root": eff_root, "extra_pruned_dirs": rig_scan.get("exclude_dirs", ()),
                "extra_pruned_rel_prefixes": eff_rel_prefixes, "sentinel_files": rig_scan.get("sentinel_files", ()),
                "excluded_paths": excluded_scan_paths, "cache_opts": cache_opts,
            },
        )
        total_scanned += scanned_n
        all_violations.extend(viols)
        fingerprinted.extend((viol, _violation_fingerprint(viol, eff_root)) for viol in viols)
    return discovered_regs, traps, total_scanned, all_violations, fingerprinted

def _run_freshness_with_rig(
    args: argparse.Namespace,
    rig_dir: Path,
    targets_json_path: Optional[Path],
) -> Dict[str, Any]:
    """Execute freshness scan applying rig.json scan exclusions and default targets."""
    rig_defaults = _load_traps_rig_defaults(rig_dir)
    rig_scan = rig_defaults.get("scan", {})
    raw_paths = getattr(args, "paths", None)
    ws_root = _resolve_ws_root(rig_dir)
    eff_paths: Optional[Sequence[Path | str]] = (
        raw_paths
        if raw_paths
        else (_resolve_existing_default_targets(rig_scan, ws_root) or None)
    )
    eff_rel_prefixes: Sequence[str] = () if raw_paths else rig_scan.get("exclude_rel_prefixes", ())
    from stigmerig.traps_freshness import run_freshness_scan

    return run_freshness_scan(
        eff_paths,
        rig_dir=rig_dir,
        targets_json=targets_json_path,
        stale_days=getattr(args, "stale_days", None),
        extra_pruned_dirs=rig_scan.get("exclude_dirs", ()),
        extra_pruned_rel_prefixes=eff_rel_prefixes,
        sentinel_files=rig_scan.get("sentinel_files", ()),
    )

def _apply_zero_scanned_warning(report: Optional[Dict[str, Any]], total_scanned: int) -> None:
    """Attach JSON warning or emit stderr warning when a trap scan inspects zero files."""
    if total_scanned != 0:
        return
    msg = "Zero files scanned; check target paths or scan exclusions."
    if report is not None:
        report["warnings"] = [msg]
    else:
        print(f"[WARN] {msg}", file=sys.stderr)

def _run_verify_receipt_cli(args: argparse.Namespace) -> int:
    """Execute `stigmerig traps verify-receipt` and return exit code."""
    from stigmerig.traps_receipt import verify_appsec_receipt

    res = verify_appsec_receipt(args.file)
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    elif res["ok"]:
        print(f"[PASS] Verified AppSec receipt ({res['findings_count']} findings, 0 unresolved CRITICAL/HIGH).")
    else:
        for msg in res.get("errors", []):
            print(f"[ERROR] {msg}", file=sys.stderr)
        if res.get("unresolved_findings"):
            print(f"[ERROR] Unresolved CRITICAL/HIGH CONFIRMED findings: {', '.join(res['unresolved_findings'])}", file=sys.stderr)
    return 0 if res["ok"] else 1

def _emit_scan_text_result(
    all_violations: Sequence[Mapping[str, Any]],
    total_scanned: int,
    trap_count: int,
    baseline_path: Optional[Path],
    suppressed_count: int,
) -> int:
    """Print human-readable trap scan output and return CLI exit code."""
    if all_violations:
        for v in all_violations:
            print(f"[VIOLATION] {v['trap_id']} - {v['title']} ({v['file']}:{v['line']})")
            if v.get("forbidden"):
                print(f"  Forbidden: {v['forbidden']}")
            print(f"  Snippet: {v['snippet']}")
            if v.get("remediation"):
                print(f"  Remediation: {v['remediation']}")
        print(f"[ERROR] Trap scan found {len(all_violations)} violation(s) across {total_scanned} file(s)", file=sys.stderr)
        return 1
    _apply_zero_scanned_warning(None, total_scanned)
    if baseline_path is not None:
        print(f"[PASS] Scanned {total_scanned} file(s) against {trap_count} active trap(s): zero new violations ({suppressed_count} suppressed by baseline).")
        return 0
    print(f"[PASS] Scanned {total_scanned} file(s) against {trap_count} active trap(s): zero violations.")
    return 0

def _run_freshness_cli(args: argparse.Namespace, rig_dir: Path) -> int:
    """Execute `stigmerig traps freshness` and emit JSON or text report."""
    raw_targets_json = getattr(args, "targets_json", None)
    targets_json_path = _traps_mod()._resolve_validated_registry_path(raw_targets_json, rig_dir) if raw_targets_json is not None else None
    report = _run_freshness_with_rig(args, rig_dir, targets_json_path)
    fail_on_expired = bool(getattr(args, "fail_on_expired", False))
    failed = fail_on_expired and bool(report["expired_annotations"])
    if getattr(args, "json", False):
        print(json.dumps({**report, "ok": not failed}, indent=2))
        return 1 if failed else 0
    expired, deprecated, stale = report["expired_annotations"], report["deprecated_unscheduled"], report["stale_files"]
    print(f"Freshness report: {len(expired)} expired, {len(deprecated)} deprecated unscheduled, {len(stale)} stale files (>{report['stale_threshold_days']}d)")
    for item in expired:
        print(f"  [EXPIRED] {item['file']}:{item['line']} ({item['trap_id']}) {item['forbidden']}")
    for item in deprecated:
        print(f"  [DEPRECATED-UNSCHEDULED] {item['file']}:{item['line']}")
    for path_str in stale:
        print(f"  [STALE] {path_str}")
    return 1 if failed else 0

def _collect_duplicate_fixture_matches(
    reg_path: Path,
    pos_fixture: str,
    created_id: str,
) -> List[Dict[str, str]]:
    """Return active existing traps whose regex matches pos_fixture."""
    if not pos_fixture or not reg_path.exists():
        return []
    active = _traps_mod().load_promoted_traps(reg_path, include_candidates=True)
    others = [
        t for t in active
        if str(t.get("trap_id") or t.get("id") or "") != created_id
        and str(t.get("status") or "").lower() != "dismissed"
    ]
    if not others:
        return []
    hits = _traps_mod().audit_content_for_traps(pos_fixture, others)
    seen: set[str] = set()
    matches: List[Dict[str, str]] = []
    for hit in hits:
        tid = str(hit.get("trap_id") or "")
        if tid and tid not in seen:
            seen.add(tid)
            matches.append({"id": tid, "title": str(hit.get("title") or "")})
    return matches


def _load_scan_baseline(args: argparse.Namespace, baseline_path: Optional[Path]) -> Tuple[Optional[Dict[Tuple[str, str, str], int]], Optional[int]]:
    if baseline_path is None:
        return None, None
    if not baseline_path.exists():
        msg = f"Baseline file not found: {baseline_path}"
        print(json.dumps({"ok": False, "error": msg, "baseline": str(baseline_path)}, indent=2) if args.json else f"[ERROR] {msg}", file=sys.stdout if args.json else sys.stderr)
        return None, 1
    try:
        return _load_traps_baseline(baseline_path), None
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        msg = f"Failed to load baseline {baseline_path}: {exc}"
        print(json.dumps({"ok": False, "error": msg, "baseline": str(baseline_path)}, indent=2) if args.json else f"[ERROR] {msg}", file=sys.stdout if args.json else sys.stderr)
        return None, 1


def _emit_scan_baseline_write(
    args: argparse.Namespace,
    scan_meta: Dict[str, Any],
    write_baseline_path: Path,
    fingerprinted_violations: List[Tuple[Dict[str, Any], Tuple[str, str, str]]],
) -> int:
    payload = _write_traps_baseline(write_baseline_path, fingerprinted_violations)
    all_violations = scan_meta["all_violations"]
    if args.json:
        discovered_regs = scan_meta["discovered_regs"]
        report = {
            "ok": True,
            "registry": str(discovered_regs[0] if len(discovered_regs) == 1 else scan_meta["reg_path"]),
            "registries": [str(p) for p in discovered_regs],
            "active_traps": len(scan_meta["traps"]),
            "scanned_files": scan_meta["total_scanned"],
            "baseline_written": str(write_baseline_path),
            "baselined_fingerprints": len(payload["entries"]),
            "baselined_violations": len(all_violations),
        }
        print(json.dumps(report, indent=2))
        return 0
    print(f"[PASS] Wrote trap baseline ({len(all_violations)} violation(s) across {len(payload['entries'])} fingerprint(s)) to {write_baseline_path}")
    return 0


def _filter_scan_baseline_violations(
    fingerprinted_violations: List[Tuple[Dict[str, Any], Tuple[str, str, str]]],
    baseline_counts: Optional[Dict[Tuple[str, str, str], int]],
    all_violations: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], int]:
    if baseline_counts is None:
        return all_violations, 0
    remaining = dict(baseline_counts)
    excess: List[Dict[str, Any]] = []
    suppressed = 0
    for viol, fp in fingerprinted_violations:
        avail = remaining.get(fp, 0)
        if avail > 0:
            remaining[fp] = avail - 1
            suppressed += 1
        else:
            excess.append(viol)
    return excess, suppressed


def _emit_scan_result(
    args: argparse.Namespace,
    scan_meta: Dict[str, Any],
    all_violations: List[Dict[str, Any]],
    baseline_path: Optional[Path],
    suppressed_count: int,
) -> int:
    total_scanned, traps, discovered_regs = scan_meta["total_scanned"], scan_meta["traps"], scan_meta["discovered_regs"]
    if args.json:
        report: Dict[str, Any] = {
            "ok": len(all_violations) == 0,
            "registry": str(discovered_regs[0] if len(discovered_regs) == 1 else scan_meta["reg_path"]),
            "registries": [str(p) for p in discovered_regs],
            "active_traps": len(traps),
            "scanned_files": total_scanned,
            "violations": all_violations,
        }
        if baseline_path is not None:
            report["baseline"] = str(baseline_path)
            report["suppressed_violations"] = suppressed_count
        if not getattr(args, "staged", False):
            _apply_zero_scanned_warning(report, total_scanned)
        print(json.dumps(report, indent=2))
        return 1 if all_violations else 0
    if getattr(args, "staged", False) and total_scanned == 0:
        print("[PASS] Scanned 0 staged file(s): zero violations.")
        return 0
    return _emit_scan_text_result(all_violations, total_scanned, len(traps), baseline_path, suppressed_count)


def _run_scan_cli(args: argparse.Namespace, rig_dir: Path, reg_path: Path) -> int:
    raw_write = getattr(args, "write_baseline", None)
    raw_base = getattr(args, "baseline", None)
    write_baseline_path = _traps_mod()._resolve_validated_registry_path(raw_write, rig_dir) if raw_write is not None else None
    baseline_path = _traps_mod()._resolve_validated_registry_path(raw_base, rig_dir) if raw_base is not None else None
    baseline_counts, err_rc = _load_scan_baseline(args, baseline_path)
    if err_rc is not None:
        return err_rc
    active_baseline = write_baseline_path or baseline_path
    excluded = (active_baseline,) if active_baseline is not None else ()
    discovered_regs, traps, total_scanned, all_violations, fingerprinted = _run_traps_scan_with_rig(
        args, rig_dir, reg_path, _load_traps_rig_defaults(rig_dir), excluded_scan_paths=excluded
    )
    scan_meta = {"reg_path": reg_path, "discovered_regs": discovered_regs, "traps": traps, "total_scanned": total_scanned, "all_violations": all_violations}
    if write_baseline_path is not None:
        return _emit_scan_baseline_write(args, scan_meta, write_baseline_path, fingerprinted)
    filtered, suppressed = _filter_scan_baseline_violations(fingerprinted, baseline_counts, all_violations)
    return _emit_scan_result(args, scan_meta, filtered, baseline_path, suppressed)


def _run_verify_cli(args: argparse.Namespace, reg_path: Path) -> int:
    ok, errors, count = _traps_mod().verify_trap_fixtures(
        reg_path, include_candidates=bool(args.include_candidates),
        require_prescriptive_on_promoted=True,
        strict_linear=bool(getattr(args, "strict_dfa", False)),
    )
    if args.json:
        print(json.dumps({"ok": ok, "success": ok, "registry": str(reg_path), "verified_traps": count, "errors": errors}, indent=2))
        return 0 if ok else 1
    if not ok:
        for err in errors:
            print(f"[ERROR] {err}", file=sys.stderr)
        return 1
    print(f"[PASS] Verified {count} trap(s) in {reg_path}.")
    return 0


def _run_seed_cli(args: argparse.Namespace, reg_path: Path) -> int:
    seeded = _traps_mod().seed_starter_traps(registry_path=reg_path, pack=args.pack, status=args.status)
    if args.json:
        print(json.dumps({"ok": True, "pack": args.pack, "status": args.status, "registry": str(reg_path), "seeded_count": len(seeded), "traps": seeded}, indent=2))
    else:
        print(f"Seeded {len(seeded)} trap(s) from pack '{args.pack}' ({args.status}) into {reg_path}")
    return 0


def _run_register_cli(args: argparse.Namespace, reg_path: Path) -> int:
    entry = _traps_mod().register_trap(
        domain=args.domain, title=args.title, pattern=args.pattern,
        forbidden=args.forbidden if args.forbidden is not None else args.title,
        source_trace=args.source_trace, pos_fixture=args.positive_fixture, neg_fixture=args.negative_fixture,
        remediation=args.remediation or "", status=args.status, target_globs=args.target_globs,
        match_mode=args.match_mode, trap_id=args.id, registry_path=reg_path,
        enforce_prescriptive_remediation=(args.status == "promoted"),
        ignore_comments=bool(getattr(args, "ignore_comments", False)),
    )
    dup_matches = _collect_duplicate_fixture_matches(reg_path, args.positive_fixture, str(entry.get("trap_id") or entry.get("id") or ""))
    if dup_matches:
        entry["duplicate_matches"] = dup_matches
        summary = ", ".join(f"{m['id']} ({m['title']})" for m in dup_matches)
        print(f"[WARN] Positive fixture also matched by existing active trap(s): {summary}", file=sys.stderr)
    print(json.dumps(entry, indent=2))
    return 0


def _run_promote_cli(args: argparse.Namespace, reg_path: Path) -> int:
    if args.pattern is None and _entry_lacks_code_fixtures(reg_path, args.id):
        raise ValueError(f"Cannot promote harvested blocker {args.id}: explicit --pattern, --positive-fixture, --negative-fixture, and --remediation are required.")
    ok = _traps_mod().promote_trap(
        trap_id=args.id, registry_path=reg_path, pattern=args.pattern, pos_fixture=args.positive_fixture,
        neg_fixture=args.negative_fixture, remediation=args.remediation, target_globs=args.target_globs,
        match_mode=args.match_mode, domain=args.domain, title=args.title, forbidden=args.forbidden, enforce_prescriptive=True,
    )
    if not ok:
        print(f"[ERROR] Trap {args.id} not found in {reg_path}", file=sys.stderr)
        return 1
    if getattr(args, "json", False):
        print(json.dumps({"ok": True, "trap_id": args.id, "status": "promoted", "registry": str(reg_path)}, indent=2))
    else:
        print(f"Promoted trap {args.id} in {reg_path}")
    return 0


def _run_dismiss_cli(args: argparse.Namespace, reg_path: Path) -> int:
    reason = str(args.reason or "").strip()
    if not reason:
        print("[ERROR] traps dismiss requires a non-empty --reason", file=sys.stderr)
        return 1
    ok = _traps_mod().dismiss_trap(trap_id=args.id, reason=reason, registry_path=reg_path)
    if not ok:
        print(f"[ERROR] Trap {args.id} not found in {reg_path}", file=sys.stderr)
        return 1
    if getattr(args, "json", False):
        print(json.dumps({"ok": True, "trap_id": args.id, "status": "dismissed", "registry": str(reg_path)}, indent=2))
    else:
        print(f"Dismissed trap {args.id} in {reg_path}")
    return 0


def _emit_conflicting_flags(args: argparse.Namespace, exc: _ConflictingFlagsError) -> int:
    """Emit structured JSON or stderr message for conflicting flags and return exit code 2."""
    if getattr(args, "json", False):
        print(json.dumps({"ok": False, "error": {"code": "CONFLICTING_FLAGS", "message": str(exc)}}, indent=2))
    else:
        print(f"[ERROR] {exc}", file=sys.stderr)
    return 2


def _run_verify_references_cli(args: argparse.Namespace, rig_dir: Path) -> int:
    """Execute `stigmerig traps verify-references` honoring CLI > rig.json > default precedence."""
    from stigmerig.traps_config import load_rig_config
    from stigmerig.traps_references import ReferenceVerifyOptions, verify_reference_digest

    ref_cfg = load_rig_config(rig_dir).get("reference_evidence", {})
    max_age = getattr(args, "max_age_days", None)
    ttl_days = max_age if max_age is not None else int(ref_cfg.get("ttl_days", 90))
    ci_env = os.environ.get("CI", "").strip().lower() in {"1", "true", "yes"}
    manifest_only = bool(getattr(args, "manifest_only", False)) or (ci_env and bool(ref_cfg.get("ci_manifest_only", False)))
    cache_arg = getattr(args, "shared_cache_dir", None)
    shared_cache = cache_arg if cache_arg is not None else ref_cfg.get("shared_cache_dir")
    stop_root = _resolve_ws_root(rig_dir) or Path(args.file).resolve().parent
    opts = ReferenceVerifyOptions(
        max_age_days=ttl_days,
        strict_ttl=bool(getattr(args, "strict_ttl", False)),
        manifest_only=manifest_only,
        shared_cache_dir=shared_cache,
        stop_root=stop_root,
    )
    res = verify_reference_digest(args.file, options=opts)
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    elif res["ok"]:
        print(f"[PASS] Verified reference digest ({res['status']}, {res['verified_files']} file(s)).")
    else:
        for msg in res.get("errors", []):
            print(f"[ERROR] {msg}", file=sys.stderr)
    return 0 if res["ok"] else 1


def _dispatch_traps_subcommand(sub: str, args: argparse.Namespace, rig_dir: Path, reg_path: Path) -> int:
    """Dispatch validated `stigmerig traps` subcommands to their handlers."""
    handlers = {
        "scan": lambda: _run_scan_cli(args, rig_dir, reg_path),
        "verify": lambda: _run_verify_cli(args, reg_path),
        "seed": lambda: _run_seed_cli(args, reg_path),
        "register": lambda: _run_register_cli(args, reg_path),
        "promote": lambda: _run_promote_cli(args, reg_path),
        "dismiss": lambda: _run_dismiss_cli(args, reg_path),
        "freshness": lambda: _run_freshness_cli(args, rig_dir),
        "verify-receipt": lambda: _run_verify_receipt_cli(args),
        "verify-references": lambda: _run_verify_references_cli(args, rig_dir),
    }
    handler = handlers.get(sub)
    if handler is None:
        raise ValueError(f"Unknown traps subcommand: {sub}")
    return handler()


def run_traps_command(args: argparse.Namespace, rig_dir: Path) -> int:
    """Execute a `stigmerig traps` subcommand and return an exit status code."""
    try:
        reg_path = validate_traps_cli_args(args, rig_dir)
        sub = args.subcommand
        if sub == "scan" and getattr(args, "root", None) is not None and getattr(args, "staged", False):
            raise _ConflictingFlagsError("CONFLICTING_FLAGS: --root cannot be combined with --staged")
    except _ConflictingFlagsError as exc:
        return _emit_conflicting_flags(args, exc)
    return _dispatch_traps_subcommand(sub, args, rig_dir, reg_path)

__all__ = ["add_traps_parser", "run_traps_command", "validate_traps_cli_args"]
