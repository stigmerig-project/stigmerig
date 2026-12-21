"""Evergreen annotation and file-freshness scanner for StigmeRig."""

from __future__ import annotations

import datetime
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from stigmerig.traps_engine import (
    DEFAULT_EXCLUDED_FILENAMES,
    MAX_FILE_SIZE,
    POLYGLOT_EXTENSIONS,
    _glob_matches,
    collect_scannable_files,
    is_target_applicable,
)


TRAP_EVG_001_REMEDIATION: str = (
    "Remove expired compatibility shim or advance its remove-when target condition."
)

_STABILITY_RE = re.compile(
    r"\x40stability:\s*(experimental|evolving|stable|deprecated)\b",
    re.IGNORECASE,
)
_REMOVE_WHEN_RE = re.compile(
    r"\x40remove-when:\s*([^\s*/;,]+)",
    re.IGNORECASE,
)
_DATE_COND_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_SEMVER_COND_RE = re.compile(r"([A-Za-z0-9_.-]+)>=([^\s]+)")


def _parse_version_tuple(ver: str) -> Tuple[int, ...]:
    """Parse a version string (with optional leading v/V) into an int tuple."""
    if not isinstance(ver, str) or not ver.strip():
        raise ValueError(f"Invalid version string: {ver!r}")
    cleaned = ver.strip()
    if cleaned[0] in ("v", "V"):
        cleaned = cleaned[1:]
    if not cleaned:
        raise ValueError(f"Invalid version string: {ver!r}")

    segments = cleaned.split(".")
    if not segments or not re.fullmatch(r"\d+", segments[0]):
        raise ValueError(f"Invalid version string: {ver!r}")

    parts: List[int] = []
    for seg in segments:
        m = re.match(r"^(\d+)", seg)
        if m is None:
            raise ValueError(f"Invalid version segment {seg!r} in {ver!r}")
        parts.append(int(m.group(1)))
    return tuple(parts)


def _find_closing_quote(line: str, start: int, quote: str) -> int:
    """Return index right after closing single-line quote, or -1 if unclosed."""
    n = len(line)
    idx = start
    while idx < n:
        ch = line[idx]
        if ch == "\\":
            idx += 2
            continue
        if ch == quote:
            return idx + 1
        idx += 1
    return -1


def _find_closing_triple(line: str, start: int, triple: str) -> int:
    """Return index right after closing triple quote on line, or -1 if unclosed."""
    n = len(line)
    idx = start
    while idx < n:
        if line[idx] == "\\":
            idx += 2
            continue
        if line.startswith(triple, idx):
            return idx + 3
        idx += 1
    return -1


def _advance_quoted_span(
    line: str,
    idx: int,
    is_python: bool,
    unclosed_quotes: set[str],
) -> Optional[Tuple[int, Optional[str]]]:
    """Handle triple or single-line quote token; return (new_idx, new_in_triple) or None."""
    if is_python and (line.startswith('"""', idx) or line.startswith("'''", idx)):
        triple = line[idx : idx + 3]
        end_triple = _find_closing_triple(line, idx + 3, triple)
        return (len(line), triple) if end_triple == -1 else (end_triple, None)
    ch = line[idx]
    if ch not in ('"', "'", "`"):
        return None
    if ch not in unclosed_quotes:
        end_q = _find_closing_quote(line, idx + 1, ch)
        if end_q != -1:
            return end_q, None
        unclosed_quotes.add(ch)
    return idx + 1, None


def _scan_line_comments(
    line: str,
    *,
    in_block: bool,
    in_triple: Optional[str],
    is_python: bool,
) -> Tuple[List[Tuple[str, str]], bool, Optional[str], bool]:
    """Extract (kind, text) comment segments from a single line while tracking multiline state."""
    segments: List[Tuple[str, str]] = []
    has_code = False
    unclosed_quotes: set[str] = set()
    n, idx = len(line), 0

    while idx < n:
        if in_triple is not None:
            has_code = True
            end_triple = _find_closing_triple(line, idx, in_triple)
            if end_triple == -1:
                break
            in_triple, idx = None, end_triple
            continue
        if in_block:
            end_block = line.find("*/", idx)
            if end_block == -1:
                segments.append(("/*", line[idx:]))
                break
            segments.append(("/*", line[idx:end_block]))
            in_block, idx = False, end_block + 2
            continue
        quoted = _advance_quoted_span(line, idx, is_python, unclosed_quotes)
        if quoted is not None:
            has_code = True
            idx, new_triple = quoted
            if new_triple is not None:
                in_triple = new_triple
                break
            continue
        if line.startswith("/*", idx):
            end_block = line.find("*/", idx + 2)
            if end_block == -1:
                segments.append(("/*", line[idx + 2 :]))
                in_block = True
                break
            segments.append(("/*", line[idx + 2 : end_block]))
            idx = end_block + 2
            continue
        ch = line[idx]
        if ch == "#":
            segments.append(("#", line[idx + 1 :]))
            break
        if line.startswith("//", idx) or line.startswith("--", idx):
            segments.append((line[idx : idx + 2], line[idx + 2 :]))
            break
        if not ch.isspace():
            has_code = True
        idx += 1

    return segments, in_block, in_triple, has_code


def _is_remove_when_expired(
    cond_raw: str,
    norm_targets: Mapping[str, str],
    today_iso: str,
) -> bool:
    """Return True when a date or runtime semver @remove-when condition has expired."""
    if _DATE_COND_RE.fullmatch(cond_raw):
        try:
            datetime.date.fromisoformat(cond_raw)
        except ValueError:
            return False
        return today_iso >= cond_raw
    m_ver = _SEMVER_COND_RE.fullmatch(cond_raw)
    if m_ver is None:
        return False
    runtime = m_ver.group(1).lower()
    if runtime not in norm_targets:
        return False
    try:
        return _parse_version_tuple(norm_targets[runtime]) >= _parse_version_tuple(m_ver.group(2))
    except ValueError:
        return False


def _collect_segment_annotations(
    seg: str,
    meta: Tuple[str, int, str],
    norm_targets: Mapping[str, str],
    today_iso: str,
) -> Tuple[List[Dict[str, Any]], bool, List[Dict[str, Any]]]:
    """Extract deprecated hits, remove-when flag, and expired hits from one comment segment."""
    rel_path, lineno, snippet = meta
    deprecated_hits = [
        {"file": rel_path, "line": lineno, "stability": "deprecated", "snippet": snippet}
        for m_stab in _STABILITY_RE.finditer(seg)
        if m_stab.group(1).lower() == "deprecated"
    ]
    has_remove_when = _REMOVE_WHEN_RE.search(seg) is not None
    expired_hits = [
        {
            "trap_id": "TRAP-EVG-001",
            "title": "Expired \x40remove-when annotation",
            "domain": "evergreen",
            "file": rel_path,
            "line": lineno,
            "forbidden": m_rw.group(1),
            "snippet": snippet,
            "remediation": TRAP_EVG_001_REMEDIATION,
        }
        for m_rw in _REMOVE_WHEN_RE.finditer(seg)
        if _is_remove_when_expired(m_rw.group(1), norm_targets, today_iso)
    ]
    return deprecated_hits, has_remove_when, expired_hits


def _update_comment_run_for_segments(
    segments: List[Tuple[str, str]],
    meta: Tuple[str, int, str],
    was_in_block: bool,
    run_state: Dict[str, Any],
    context: Tuple[Mapping[str, str], str, List[Dict[str, Any]], List[Dict[str, Any]]],
) -> None:
    norm_targets, today_iso, expired_annotations, deprecated_unscheduled = context
    for kind, seg in segments:
        if run_state["kind"] is not None and (kind != run_state["kind"] or (kind == "/*" and not was_in_block)):
            if run_state["deprecated"] and not run_state["has_rw"]:
                deprecated_unscheduled.extend(run_state["deprecated"])
            run_state["kind"], run_state["deprecated"], run_state["has_rw"] = None, [], False
        run_state["kind"] = kind
        dep_hits, has_rw, exp_hits = _collect_segment_annotations(seg, meta, norm_targets, today_iso)
        run_state["deprecated"].extend(dep_hits)
        run_state["has_rw"] = run_state["has_rw"] or has_rw
        expired_annotations.extend(exp_hits)


def scan_annotations_in_text(
    text: str,
    rel_path: str,
    platform_targets: Mapping[str, str],
    today_iso: str,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Scan comment segments for \x40stability and \x40remove-when annotations."""
    expired_annotations: List[Dict[str, Any]] = []
    deprecated_unscheduled: List[Dict[str, Any]] = []
    norm_targets = {str(k).strip().lower(): str(v).strip() for k, v in platform_targets.items()}
    context = (norm_targets, today_iso, expired_annotations, deprecated_unscheduled)
    is_python = rel_path.lower().endswith((".py", ".pyi"))
    in_block, in_triple = False, None
    run_state: Dict[str, Any] = {"kind": None, "deprecated": [], "has_rw": False}

    def _flush_run() -> None:
        if run_state["deprecated"] and not run_state["has_rw"]:
            deprecated_unscheduled.extend(run_state["deprecated"])
        run_state["kind"], run_state["deprecated"], run_state["has_rw"] = None, [], False

    for lineno, line in enumerate(text.splitlines(), start=1):
        was_in_block = in_block
        segments, in_block, in_triple, has_code = _scan_line_comments(
            line, in_block=in_block, in_triple=in_triple, is_python=is_python,
        )
        if (not segments and not was_in_block) or (has_code and not was_in_block):
            _flush_run()
            if not segments:
                continue
        _update_comment_run_for_segments(segments, (rel_path, lineno, line.strip()[:160]), was_in_block, run_state, context)
        if was_in_block and not in_block:
            _flush_run()

    _flush_run()
    return expired_annotations, deprecated_unscheduled


def collect_recently_touched_paths(repo_root: Path, stale_days: int) -> Optional[set[str]]:
    """Return POSIX relative paths touched in git history within stale_days, or None if unavailable."""
    if isinstance(stale_days, bool) or not isinstance(stale_days, int) or stale_days < 1:
        raise ValueError("stale_days must be a positive integer")
    try:
        proc = subprocess.run(
            [
                "git",
                "log",
                "--no-renames",
                f"--since={stale_days}.days",
                "--format=__COMMIT__%ct",
                "--name-only",
            ],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0:
        return None

    touched: set[str] = set()
    for raw_line in (proc.stdout or "").splitlines():
        entry = raw_line.strip()
        if not entry or entry.startswith("__COMMIT__"):
            continue
        norm = entry.replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        if norm:
            touched.add(norm)
    return touched


def _merge_platform_targets(raw_targets: Mapping[Any, Any], source_desc: str, platform_targets: Dict[str, str]) -> None:
    staged: Dict[str, str] = {}
    for k, v in raw_targets.items():
        if not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip():
            raise ValueError(f"Invalid platform target entry in {source_desc}: {k!r}")
        staged[k.strip().lower()] = v.strip()
    platform_targets.update(staged)


def _parse_freshness_stale_days(raw_fresh: Mapping[str, Any], source_desc: str, resolved_days: int) -> int:
    cand_days = raw_fresh.get("stale_threshold_days")
    if cand_days is None:
        cand_days = raw_fresh.get("stale_days")
    if cand_days is None:
        return resolved_days
    if isinstance(cand_days, bool) or not isinstance(cand_days, int) or cand_days < 1:
        raise ValueError(f"Invalid 'stale_threshold_days' in {source_desc}: expected positive integer")
    return cand_days


def _parse_freshness_globs(raw_fresh: Mapping[str, Any], source_desc: str, protected_globs: Tuple[str, ...]) -> Tuple[str, ...]:
    if "protected_globs" not in raw_fresh or raw_fresh["protected_globs"] is None:
        return protected_globs
    raw_globs = raw_fresh["protected_globs"]
    if not isinstance(raw_globs, (list, tuple)) or any(not isinstance(g, str) or not g.strip() for g in raw_globs):
        raise ValueError(f"Invalid 'protected_globs' in {source_desc}: expected list of non-empty strings")
    return tuple(g.strip().replace("\\", "/") for g in raw_globs)


def _apply_freshness_mapping(
    payload: Mapping[str, Any],
    source_desc: str,
    platform_targets: Dict[str, str],
    resolved_days: int,
    protected_globs: Tuple[str, ...],
    *,
    allow_flat_targets: bool = False,
) -> Tuple[int, Tuple[str, ...]]:
    has_structured_keys = "platform_targets" in payload or "freshness" in payload
    if allow_flat_targets and not has_structured_keys and payload:
        _merge_platform_targets(payload, source_desc, platform_targets)
        return resolved_days, protected_globs
    if "platform_targets" in payload and payload["platform_targets"] is not None:
        raw_targets = payload["platform_targets"]
        if not isinstance(raw_targets, Mapping):
            raise ValueError(f"Invalid 'platform_targets' in {source_desc}: expected object")
        _merge_platform_targets(raw_targets, source_desc, platform_targets)
    if "freshness" in payload and payload["freshness"] is not None:
        raw_fresh = payload["freshness"]
        if not isinstance(raw_fresh, Mapping):
            raise ValueError(f"Invalid 'freshness' in {source_desc}: expected object")
        resolved_days = _parse_freshness_stale_days(raw_fresh, source_desc, resolved_days)
        protected_globs = _parse_freshness_globs(raw_fresh, source_desc, protected_globs)
    return resolved_days, protected_globs


def _resolve_freshness_config(
    rig_dir: Optional[Path],
    targets_json: Optional[Path],
    stale_days: Optional[int],
) -> Tuple[Dict[str, str], int, Tuple[str, ...]]:
    platform_targets: Dict[str, str] = {}
    resolved_days = 180
    protected_globs: Tuple[str, ...] = ("**/migrations/**", "**/contracts/**")

    if rig_dir is not None:
        rig_cfg = Path(rig_dir) / "rig.json"
        if rig_cfg.exists():
            try:
                from stigmerig.safe_io import read_regular_nonlink_json

                raw_rig = read_regular_nonlink_json(rig_cfg)
            except (OSError, ValueError) as exc:
                raise ValueError(f"Invalid rig configuration in {rig_cfg}: {exc}") from exc
            if not isinstance(raw_rig, dict):
                raise ValueError(f"Invalid rig configuration in {rig_cfg}: expected JSON object")
            resolved_days, protected_globs = _apply_freshness_mapping(
                raw_rig,
                str(rig_cfg),
                platform_targets,
                resolved_days,
                protected_globs,
            )

    if targets_json is not None:
        t_path = Path(targets_json)
        if not t_path.exists():
            raise FileNotFoundError(f"Targets configuration file not found: {t_path}")
        from stigmerig.safe_io import read_regular_nonlink_json

        raw_targets = read_regular_nonlink_json(t_path)
        if not isinstance(raw_targets, dict):
            raise ValueError(f"Invalid targets configuration in {t_path}: expected JSON object")
        resolved_days, protected_globs = _apply_freshness_mapping(
            raw_targets,
            str(t_path),
            platform_targets,
            resolved_days,
            protected_globs,
            allow_flat_targets=True,
        )

    if stale_days is not None:
        if isinstance(stale_days, bool) or not isinstance(stale_days, int) or stale_days < 1:
            raise ValueError("stale_days must be a positive integer")
        resolved_days = stale_days

    if isinstance(resolved_days, bool) or not isinstance(resolved_days, int) or resolved_days < 1:
        raise ValueError("stale_days must be a positive integer")

    return platform_targets, resolved_days, protected_globs


def _git_ls_files_proc(repo_root: Path) -> Optional[subprocess.CompletedProcess[str]]:
    """Run read-only `git ls-files` inside repo_root, returning None if git is unavailable."""
    try:
        return subprocess.run(
            ["git", "ls-files"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None


def _parse_freshness_filters(options: Dict[str, Any]) -> Dict[str, Any]:
    extra_pruned_dirs = options.pop("extra_pruned_dirs", ())
    extra_pruned_rel_prefixes = options.pop("extra_pruned_rel_prefixes", ())
    sentinel_files = options.pop("sentinel_files", ())
    excluded_filenames = options.pop("excluded_filenames", DEFAULT_EXCLUDED_FILENAMES)
    if options:
        unexpected = ", ".join(sorted(options))
        raise TypeError(f"run_freshness_scan() got unexpected keyword argument(s): {unexpected}")
    return {
        "extra_pruned_dirs": extra_pruned_dirs,
        "extra_pruned_rel_prefixes": extra_pruned_rel_prefixes,
        "sentinel_files": sentinel_files,
        "excluded_filenames": excluded_filenames,
    }


def _resolve_freshness_targets(
    paths: Optional[Sequence[Path | str]],
    targets_json: Optional[Path | str],
    rig_dir: Optional[Path],
    repo_root: Optional[Path],
) -> Tuple[Path, Optional[Path], List[Path]]:
    if repo_root is not None:
        eff_root = Path(repo_root).resolve()
    elif rig_dir is not None:
        eff_root = Path(rig_dir).parent.resolve()
    else:
        eff_root = Path.cwd().resolve()
    targets_path: Optional[Path] = None
    if targets_json is not None:
        targets_path = Path(targets_json)
        if not targets_path.is_absolute() and repo_root is not None and not targets_path.exists():
            targets_path = eff_root / targets_path
    if not paths:
        return eff_root, targets_path, [eff_root]
    scan_targets: List[Path] = []
    for raw_p in paths:
        cand = Path(raw_p)
        if not cand.is_absolute():
            alt = eff_root / cand
            if (repo_root is not None and alt.exists()) or (not cand.exists() and alt.exists()):
                cand = alt
        scan_targets.append(cand)
    return eff_root, targets_path, scan_targets


def _collect_unique_scannable_files(
    scan_targets: Sequence[Path],
    eff_root: Path,
    filters: Dict[str, Any],
) -> List[Path]:
    scannable_files: List[Path] = []
    seen: set[Path] = set()
    for target in scan_targets:
        for cand_file in collect_scannable_files(
            target, extensions=POLYGLOT_EXTENSIONS, repo_root=eff_root, max_file_size=MAX_FILE_SIZE, **filters
        ):
            try:
                key = cand_file.resolve()
            except OSError:
                key = cand_file
            if key not in seen:
                seen.add(key)
                scannable_files.append(cand_file)
    return scannable_files


def _scan_annotations_in_files(
    scannable_files: Sequence[Path],
    eff_root: Path,
    platform_targets: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    today_iso = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    expired: List[Dict[str, Any]] = []
    deprecated: List[Dict[str, Any]] = []
    for file_path in scannable_files:
        try:
            rel_path = file_path.resolve().relative_to(eff_root).as_posix()
        except ValueError:
            rel_path = file_path.as_posix()
        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        f_exp, f_dep = scan_annotations_in_text(content, rel_path, platform_targets, today_iso)
        expired.extend(f_exp)
        deprecated.extend(f_dep)
    return expired, deprecated


def _resolve_scoped_prefixes(
    paths: Optional[Sequence[Path | str]],
    scan_targets: Sequence[Path],
    eff_root: Path,
) -> Tuple[bool, List[str]]:
    if not paths:
        return True, []
    scoped_prefixes: List[str] = []
    for cand in scan_targets:
        try:
            resolved_cand = cand.resolve()
        except OSError:
            continue
        if resolved_cand == eff_root:
            return True, []
        try:
            rel_cand = resolved_cand.relative_to(eff_root).as_posix()
        except ValueError:
            continue
        if rel_cand == ".":
            return True, []
        scoped_prefixes.append(rel_cand.rstrip("/"))
    return False, scoped_prefixes


def _collect_stale_tracked_files(
    ls_proc: Any,
    recently_touched: Any,
    eff_root: Path,
    scope_info: Tuple[bool, List[str]],
    filter_cfg: Tuple[Dict[str, Any], Sequence[str]],
) -> List[str]:
    if recently_touched is None or ls_proc is None or ls_proc.returncode != 0:
        return []
    scope_all, scoped_prefixes = scope_info
    filters, protected_globs = filter_cfg
    stale_files: List[str] = []
    for raw_tracked in (ls_proc.stdout or "").splitlines():
        rel_str = raw_tracked.strip().replace("\\", "/")
        while rel_str.startswith("./"):
            rel_str = rel_str[2:]
        if not rel_str or rel_str in recently_touched:
            continue
        if not scope_all and not any(rel_str == p or rel_str.startswith(p + "/") for p in scoped_prefixes):
            continue
        rel_posix = PurePosixPath(rel_str)
        if not is_target_applicable(eff_root / rel_posix, (), repo_root=eff_root, **filters):
            continue
        if any(_glob_matches(rel_posix, rel_posix.name, pat) for pat in protected_globs):
            continue
        stale_files.append(rel_str)
    return sorted(stale_files)


def run_freshness_scan(
    paths: Optional[Sequence[Path | str]] = None,
    *,
    rig_dir: Optional[Path] = None,
    targets_json: Optional[Path | str] = None,
    stale_days: Optional[int] = None,
    repo_root: Optional[Path] = None,
    **options: Any,
) -> Dict[str, Any]:
    """Scan polyglot annotations for expiration and detect stale git-tracked files."""
    filters = _parse_freshness_filters(options)
    eff_root, targets_path, scan_targets = _resolve_freshness_targets(paths, targets_json, rig_dir, repo_root)
    platform_targets, resolved_days, protected_globs = _resolve_freshness_config(
        Path(rig_dir) if rig_dir is not None else None, targets_path, stale_days
    )
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        fut_touched = pool.submit(collect_recently_touched_paths, eff_root, resolved_days)
        fut_ls = pool.submit(_git_ls_files_proc, eff_root)
        scannable = _collect_unique_scannable_files(scan_targets, eff_root, filters)
        expired, deprecated = _scan_annotations_in_files(scannable, eff_root, platform_targets)
        recently_touched, ls_proc = fut_touched.result(), fut_ls.result()
    scope_info = _resolve_scoped_prefixes(paths, scan_targets, eff_root)
    stale_files = _collect_stale_tracked_files(ls_proc, recently_touched, eff_root, scope_info, (filters, protected_globs))
    return {
        "expired_annotations": expired,
        "deprecated_unscheduled": deprecated,
        "stale_files": stale_files,
        "stale_threshold_days": resolved_days,
    }


__all__ = [
    "TRAP_EVG_001_REMEDIATION",
    "_apply_freshness_mapping",
    "_git_ls_files_proc",
    "_parse_version_tuple",
    "_resolve_freshness_config",
    "collect_recently_touched_paths",
    "run_freshness_scan",
    "scan_annotations_in_text",
]
