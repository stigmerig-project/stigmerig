"""Single-process pre-submission gate aggregating secrets, traps, health, test-lock, and friction."""

from __future__ import annotations

import argparse
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from stigmerig.rules import SCHEMA_VERSION
from stigmerig.safe_io import GIT_ENV_STRIP as _GIT_ENV_STRIP, has_sentinel_ancestor as _safe_has_sentinel
from stigmerig.term_sanitize import sanitize_cowan_text as _clean_gate_line
_GIT_EXCLUDES = (
    ":(exclude).stigmerig",
    ":(exclude).stigmerig/**",
    ":(exclude).worktrees",
    ":(exclude).worktrees/**",
    ":(exclude)*.db-wal",
    ":(exclude)*.db-shm",
)
_MAX_GATE_FILE_BYTES: int = 2 * 1024 * 1024


def _run_git_lines(ws_root: Path, *git_args: str) -> Optional[List[str]]:
    """Run git safely inside ws_root with stripped repo env overrides."""
    clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
    try:
        proc = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", *git_args],
            cwd=str(ws_root),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout.splitlines() if proc.returncode == 0 else None


def _run_git_text(ws_root: Path, *git_args: str) -> str:
    """Return raw git stdout text or empty string on failure."""
    lines = _run_git_lines(ws_root, *git_args)
    return "\n".join(lines) if lines else ""


def _normalize_git_paths(lines: Sequence[str], rel_prefix: str = "") -> List[str]:
    """Deduplicate git path lines, strip nested sub-rig prefix, and skip StigmeRig internals."""
    seen: set[str] = set()
    out: List[str] = []
    prefix_slash = f"{rel_prefix}/" if rel_prefix else ""
    for raw in lines:
        norm = raw.strip().replace("\\", "/").lstrip("/")
        if prefix_slash:
            if not norm.startswith(prefix_slash):
                continue
            norm = norm[len(prefix_slash):]
        if (
            not norm
            or norm in (".stigmerig", ".worktrees")
            or norm.startswith((".stigmerig/", ".worktrees/"))
            or norm.endswith((".db-wal", ".db-shm"))
            or norm in seen
        ):
            continue
        seen.add(norm)
        out.append(norm)
    return out


def _resolve_git_rel_prefix(ws_root: Path) -> Optional[str]:
    """Return POSIX prefix from git toplevel to ws_root, '' at root, or None outside git."""
    if (ws_root / ".git").exists():
        return ""
    lines = _run_git_lines(ws_root, "rev-parse", "--show-toplevel")
    if not lines:
        return None
    try:
        rel = ws_root.resolve().relative_to(Path(lines[0].strip()).resolve()).as_posix()
    except ValueError:
        return None
    return "" if rel == "." else rel


def _run_git_z_paths(ws_root: Path, *git_args: str) -> Optional[List[str]]:
    """Run a git command emitting NUL-delimited raw bytes and decode UTF-8 paths."""
    clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
    try:
        proc = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", *git_args],
            cwd=str(ws_root), env=clean_env, capture_output=True, text=False, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    raw_out = proc.stdout or b""
    if isinstance(raw_out, (bytes, bytearray)):
        return [part.decode("utf-8", errors="replace") for part in raw_out.split(b"\x00") if part]
    return [part for part in str(raw_out).split("\x00") if part]


def _collect_mode_paths(ws_root: Path, mode: str) -> Optional[List[str]]:
    """Collect relative POSIX file paths for changed/staged modes, or None on git failure."""
    rel_prefix = _resolve_git_rel_prefix(ws_root)
    if rel_prefix is None:
        return []
    if mode == "staged":
        lines = _run_git_z_paths(ws_root, "diff", "--no-ext-diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR", "--", ".", *_GIT_EXCLUDES)
        return None if lines is None else _normalize_git_paths(lines, rel_prefix)
    clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
    try:
        proc = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "status", "--porcelain=v1", "-z", "-uall", "--", ".", *_GIT_EXCLUDES],
            cwd=str(ws_root), env=clean_env, capture_output=True, text=False, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    raw_text = proc.stdout.decode("utf-8", errors="replace") if isinstance(proc.stdout, (bytes, bytearray)) else str(proc.stdout or "")
    return _normalize_git_paths(_parse_porcelain_z(raw_text), rel_prefix)


def _parse_porcelain_z(stdout: str) -> List[str]:
    """Extract non-deleted file paths from git status --porcelain=v1 -z output."""
    raw_paths: List[str] = []
    entries = stdout.split("\x00")
    i = 0
    while i < len(entries):
        rec = entries[i]
        i += 1
        if len(rec) < 4:
            continue
        code, path_str = rec[:2], rec[3:]
        if "D" in code and "R" not in code:
            continue
        if code[0] in ("R", "C") or code[1] in ("R", "C"):
            i += 1
        raw_paths.append(path_str)
    return raw_paths


def _is_link_or_sentinel(fpath: Path, ws_root: Path, pruned: set[str], sentinels: set[str]) -> bool:
    """Reject symlinks/junctions (leaf or ancestor), pruned directory parts, or sentinel-contained paths."""
    from stigmerig.leaks import _has_ancestor_sentinel, _path_in_pruned_parts
    from stigmerig.safe_io import is_reparse_or_junction

    ws_res = ws_root.resolve()
    if is_reparse_or_junction(fpath):
        return True
    for anc in fpath.parents:
        if anc == ws_root or anc == ws_res:
            break
        if is_reparse_or_junction(anc):
            return True
    if not fpath.is_file():
        return True
    try:
        if not fpath.resolve().is_relative_to(ws_res):
            return True
    except OSError:
        return True
    if _path_in_pruned_parts(fpath, ws_root, pruned):
        return True
    return bool(sentinels and _has_ancestor_sentinel(fpath, ws_root, sentinels))


def _read_candidate_texts(
    ws_root: Path,
    rel_paths: Sequence[str],
    cfg: Mapping[str, Any],
) -> Tuple[Dict[str, str], List[Dict[str, Any]]]:
    """Read each eligible changed file once and flag stray .env warnings."""
    from stigmerig.traps import DEFAULT_PRUNED_DIRS

    scan_cfg = cfg.get("scan", {})
    pruned = set(DEFAULT_PRUNED_DIRS) | set(scan_cfg.get("exclude_dirs", ()))
    sentinels = set(scan_cfg.get("sentinel_files", ()))
    ignores = set(scan_cfg.get("ignore_files", ()))
    texts: Dict[str, str] = {}
    env_findings: List[Dict[str, Any]] = []
    for rel in rel_paths:
        fpath = ws_root / rel
        if _is_link_or_sentinel(fpath, ws_root, pruned, sentinels):
            continue
        if fpath.name == ".env":
            env_findings.append({"gate": "secrets", "path": rel, "line": 1, "message": "Tracked or staged .env file"})
            continue
        if fpath.name in ignores:
            continue
        try:
            if fpath.stat().st_size > _MAX_GATE_FILE_BYTES:
                continue
            texts[rel] = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
    return texts, env_findings


def _scan_texts_for_secrets(
    texts: Mapping[str, str],
    cfg: Mapping[str, Any],
    env_findings: Sequence[Dict[str, Any]],
    *,
    entropy: bool = False,
) -> List[Dict[str, Any]]:
    """Scan in-memory file contents once against secret patterns and optional entropy DLP."""
    from stigmerig.leaks import DEFAULT_SECRET_PATTERNS, SCANNABLE_EXTENSIONS, _scan_text_patterns, find_entropy_findings

    patterns = (*DEFAULT_SECRET_PATTERNS, *tuple(cfg.get("secrets", {}).get("extra_patterns", ())))
    out = list(env_findings)
    for rel, content in texts.items():
        if Path(rel).suffix.lower() not in SCANNABLE_EXTENSIONS:
            continue
        out.extend({"gate": "secrets", "path": h["path"], "line": h["line"], "message": h["description"]} for h in _scan_text_patterns(rel, content, patterns))
        if entropy:
            out.extend({"gate": "secrets", "path": rel, "line": h["line"], "message": h["description"]} for h in find_entropy_findings(rel, content))
    return out


def _load_promoted_traps(regs: Sequence[Path]) -> List[Dict[str, Any]]:
    """Load promoted trap definitions from discovered registries without traps_cli."""
    import json

    by_id: Dict[str, Dict[str, Any]] = {}
    for reg_p in regs:
        try:
            from stigmerig.safe_io import read_regular_nonlink_json_value

            raw = read_regular_nonlink_json_value(reg_p)
        except (OSError, ValueError):
            continue
        rows = raw.get("traps", raw) if isinstance(raw, dict) else raw
        if not isinstance(rows, list):
            continue
        for item in rows:
            if isinstance(item, dict) and str(item.get("status") or "promoted").strip().lower() == "promoted":
                by_id[str(item.get("id") or len(by_id))] = item
    return list(by_id.values())


def _scan_texts_for_traps(
    ws_root: Path,
    rig_dir: Path,
    texts: Mapping[str, str],
    cfg: Mapping[str, Any],
) -> Tuple[List[Dict[str, Any]], int]:
    """Audit in-memory changed files once against active StigmeRig trap invariants."""
    from stigmerig.traps_cache import audit_file_prepared, prepare_traps
    from stigmerig.traps_config import _load_traps_rig_defaults
    from stigmerig.traps_engine import DEFAULT_EXCLUDED_FILENAMES, POLYGLOT_EXTENSIONS, _fast_scan_hooks, discover_repo_trap_registries

    defaults = _load_traps_rig_defaults(rig_dir)
    reg_override = defaults.get("registry_path")
    regs = [reg_override] if reg_override is not None and reg_override.exists() else discover_repo_trap_registries(ws_root, rig_dir)
    hooks = _fast_scan_hooks()
    prepared = prepare_traps(_load_promoted_traps(regs), hooks)
    rel_prefixes = tuple(str(p).strip().replace("\\", "/").strip("/") for p in cfg.get("scan", {}).get("exclude_rel_prefixes", ()) if str(p).strip())
    excluded = set(DEFAULT_EXCLUDED_FILENAMES)
    violations: List[Dict[str, Any]] = []
    scanned = 0
    for rel, content in texts.items():
        p = ws_root / rel
        if p.name in excluded or p.suffix.lower() not in POLYGLOT_EXTENSIONS:
            continue
        if any(rel == pref or rel.startswith(pref + "/") for pref in rel_prefixes):
            continue
        scanned += 1
        for hit in audit_file_prepared(p, (rel, False), prepared, hooks, content=content):
            violations.append({"gate": "traps", "path": rel, "line": hit.get("line", 1), "message": f"{hit.get('trap_id')}: {hit.get('title')}"})
    return violations, scanned


def _filter_unignored_env_warnings(ws_root: Path, warnings: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Keep plaintext .env warnings only for tracked or unignored files."""
    if not warnings:
        return []
    all_hits = [{"gate": "secrets", "path": w.get("path", ""), "line": 1, "message": w.get("message", "env warning")} for w in warnings]
    if not (ws_root / ".git").exists():
        return all_hits
    cand_paths = [str(w.get("path") or "").replace("\\", "/").lstrip("/") for w in warnings if w.get("path")]
    if not cand_paths:
        return []
    lines = _run_git_lines(ws_root, "--literal-pathspecs", "ls-files", "--cached", "--others", "--exclude-standard", "--", *cand_paths)
    if lines is None:
        return all_hits
    active = {ln.strip().replace("\\", "/").lstrip("/") for ln in lines if ln.strip()}
    return [h for h in all_hits if str(h["path"]).replace("\\", "/").lstrip("/") in active]


def _scan_full_secrets_and_traps(
    ws_root: Path,
    rig_dir: Path,
    cfg: Mapping[str, Any],
    *,
    entropy: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], int]:
    """Run full-tree gate secrets + cached traps scans via default_targets."""
    from stigmerig.leaks import run_secret_scan
    from stigmerig.traps_cli import _run_traps_scan_with_rig
    from stigmerig.traps_config import _load_traps_rig_defaults

    scan_cfg = cfg.get("scan", {})
    sec = run_secret_scan(
        ws_root,
        extra_patterns=cfg.get("secrets", {}).get("extra_patterns", ()),
        extra_pruned_dirs=scan_cfg.get("exclude_dirs", ()),
        sentinel_files=scan_cfg.get("sentinel_files", ()),
        ignore_files=scan_cfg.get("ignore_files", ()),
        entropy=entropy,
    )
    sec_viols = [{"gate": "secrets", "path": f.get("path", ""), "line": f.get("line", 1), "message": f.get("description", "secret")} for f in sec.get("findings", ())]
    sec_viols.extend(_filter_unignored_env_warnings(ws_root, sec.get("warnings", ())))

    ns = argparse.Namespace(registry=None, include_candidates=False, staged=False, full=False, write_baseline=None, paths=None)
    defaults = _load_traps_rig_defaults(rig_dir)
    _, _, scanned_n, trap_hits, _ = _run_traps_scan_with_rig(ns, rig_dir, rig_dir / "traps.json", defaults)
    trap_viols = [{"gate": "traps", "path": h.get("file", ""), "line": h.get("line", 1), "message": f"{h.get('trap_id')}: {h.get('title')}"} for h in trap_hits]
    return sec_viols, trap_viols, max(int(sec.get("scanned_files", 0)), int(scanned_n))


def _audit_fast_health_file(ws_root: Path, rel: str, content: str) -> List[Dict[str, Any]]:
    """Evaluate Core-4 limits for one in-memory changed file cleanly."""
    from stigmerig.health import _evaluate_unit_ratchet, _read_git_content, measure_units

    curr_units = measure_units(rel, content)
    if not any(u["loc"] > 60 or u["cc"] > 15 or u["params"] > 6 for u in curr_units):
        return []
    base_text = _read_git_content(ws_root, "HEAD", rel)
    base_by_name = {u["name"]: u for u in (measure_units(rel, base_text) if base_text else [])}
    limits = {"max_loc": 60, "max_cc": 15, "max_params": 6}
    return [
        {"gate": "health_diff", "path": rel, "line": 1, "message": f"{v.get('unit')} breached {v.get('metric')} ({v.get('after')} > {v.get('limit')})"}
        for u in curr_units
        for v in _evaluate_unit_ratchet(rel, u, base_by_name.get(u["name"]), limits)
    ]


def _check_health_diff_gate(
    ws_root: Path,
    cfg: Mapping[str, Any],
    rel_paths: Optional[Sequence[str]],
    texts: Optional[Mapping[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Run Core-4 diff health ratchets over changed files or full working diff."""
    from stigmerig.health import CODE_HEALTH_EXTENSIONS, audit_git_diff

    if not (ws_root / ".git").exists():
        return []
    scan_cfg = cfg.get("scan", {})
    if rel_paths is not None and texts is not None:
        rel_prefs = tuple(str(p).strip().replace("\\", "/").strip("/") for p in scan_cfg.get("exclude_rel_prefixes", ()) if str(p).strip())
        out: List[Dict[str, Any]] = []
        for rel in rel_paths:
            if rel in texts and Path(rel).suffix.lower() in CODE_HEALTH_EXTENSIONS and not any(rel == pref or rel.startswith(pref + "/") for pref in rel_prefs):
                out.extend(_audit_fast_health_file(ws_root, rel, texts[rel]))
        return out
    res = audit_git_diff(
        ws_root,
        base_ref="HEAD",
        paths=list(rel_paths) if rel_paths else None,
        extra_pruned_dirs=(*scan_cfg.get("exclude_dirs", ()), *scan_cfg.get("exclude_rel_prefixes", ())),
        sentinel_files=scan_cfg.get("sentinel_files", ()),
    )
    return [
        {"gate": "health_diff", "path": v.get("path", ""), "line": 1, "message": f"{v.get('unit')} breached {v.get('metric')} ({v.get('after')} > {v.get('limit')})"}
        for v in res.get("violations", ())
    ]


def _resolve_locked_paths(ws_root: Path, rel_paths: Sequence[str], cfg: Mapping[str, Any]) -> List[str]:
    """Identify touched test files covered by test_lock_mode and excludes."""
    from stigmerig.db_helpers import _canonicalize_rel_posix_path, _git_head_exists_or_error, _is_test_path, _match_segment_glob

    excludes = cfg.get("test_lock_exclude_globs") or ()
    canon_cands: List[str] = []
    for p in rel_paths:
        try:
            cp = _canonicalize_rel_posix_path(p)
        except ValueError:
            cp = p.strip().replace("\\", "/").lstrip("/")
        if _is_test_path(cp) and not any(_match_segment_glob(cp, pat) for pat in excludes):
            canon_cands.append(cp)
    cands = sorted(set(canon_cands))
    if not cands or cfg.get("test_lock_mode", "all") != "existing_only" or not (ws_root / ".git").exists():
        return cands
    ls_lines = _run_git_z_paths(ws_root, "ls-tree", "-r", "-z", "--name-only", "HEAD")
    if ls_lines is None:
        return cands if _git_head_exists_or_error(ws_root) else []
    existing = {ln.strip().replace("\\", "/").lstrip("/") for ln in ls_lines if ln.strip()}
    return [p for p in cands if p in existing]


def _load_task_row(rig_dir: Path, task_id: Optional[str]) -> Optional[Dict[str, Any]]:
    """Read optional task metadata if queue.db is initialized."""
    if not task_id or not (rig_dir / "queue.db").is_file():
        return None
    from stigmerig.db import StigmeRigDB

    return StigmeRigDB(rig_dir=rig_dir).get_task(task_id)


def _scan_locked_diff(
    ws_root: Path,
    mode: str,
    locked: Sequence[str],
) -> List[Dict[str, Any]]:
    """Inspect git diff over locked test files for deleted or tautological assertions."""
    from stigmerig.wave import _detect_tautological_test_additions, _detect_test_assertion_deletions

    diff_args = (
        ("--literal-pathspecs", "diff", "--cached", "-U0", "--no-ext-diff", "--", *locked)
        if mode == "staged"
        else ("--literal-pathspecs", "diff", "-U0", "--no-ext-diff", "HEAD", "--", *locked)
    )
    diff_text = _run_git_text(ws_root, *diff_args)
    locked_set = set(locked)
    del_hits = [
        {"gate": "test_lock", "path": p, "line": 1, "message": "Removed or modified existing test assertion"}
        for p in _detect_test_assertion_deletions(diff_text) if p in locked_set
    ]
    taut_hits = [
        {"gate": "test_lock", "path": p, "line": 1, "message": "Added tautological test assertion"}
        for p in _detect_tautological_test_additions(diff_text) if p in locked_set
    ]
    return [*del_hits, *taut_hits]


def _check_test_lock_gate(
    ws_root: Path,
    mode: str,
    rel_paths: Sequence[str],
    cfg: Mapping[str, Any],
    task: Optional[Mapping[str, Any]],
) -> List[Dict[str, Any]]:
    """Verify locked test files have no assertion weakening or unauthorized mutations."""
    task_tags = {t.strip().lower() for t in str((task or {}).get("tags") or "").split(",") if t.strip()}
    lock_active = bool(cfg.get("enforce_test_lock")) or ("lock-tests" in task_tags)
    if not rel_paths or not lock_active:
        return []
    locked = _resolve_locked_paths(ws_root, rel_paths, cfg)
    if not locked:
        return []
    arch = str((task or {}).get("archetype") or "").strip().lower()
    if task is not None and arch != "unit_tester":
        return [{"gate": "test_lock", "path": p, "line": 1, "message": f"Task '{task.get('id')}' ({arch or 'unknown'}) modified locked test"} for p in locked]
    return _scan_locked_diff(ws_root, mode, locked)


def _check_high_friction(
    rel_paths: Sequence[str],
    cfg: Mapping[str, Any],
    task: Optional[Mapping[str, Any]],
) -> List[str]:
    """Return matching high-friction path globs or task tags."""
    from stigmerig.db_helpers import _match_segment_glob

    matches: List[str] = []
    globs = cfg.get("high_friction_globs") or ()
    for rel in rel_paths:
        if any(_match_segment_glob(rel, pat) for pat in globs):
            matches.append(f"glob:{rel}")
    if task is not None:
        tags_cfg = cfg.get("high_friction_tags") or frozenset()
        t_tags = {t.strip().lower() for t in str(task.get("tags") or "").split(",") if t.strip()}
        for tag in sorted(t_tags & set(tags_cfg)):
            matches.append(f"tag:{tag}")
    return matches


def _next_gate_action(ok: bool, friction_matches: Sequence[str]) -> str:
    """Summarize the single next recommended operator action."""
    if not ok:
        return "Fix failing gate violations before submitting task review or completion."
    if friction_matches:
        return "All hard gates passed; attach --evidence receipt for high-friction scope."
    return "All gates passed; ready for task review/done."


def _read_task_claimed_paths(rig_dir: Path, task_id: Optional[str]) -> List[str]:
    """Read tasks.claimed_paths_json read-only from queue.db; return [] if absent."""
    import sqlite3

    queue_db = rig_dir / "queue.db"
    if not task_id or not queue_db.is_file():
        return []
    try:
        conn = sqlite3.connect(f"file:{queue_db}?mode=ro", uri=True, timeout=2.0)
    except sqlite3.Error:
        return []
    try:
        row = conn.execute("SELECT claimed_paths_json FROM tasks WHERE id = ?", (task_id,)).fetchone()
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    if not row or not row[0]:
        return []
    try:
        raw = json.loads(row[0])
    except (TypeError, ValueError):
        return []
    if not isinstance(raw, list):
        return []
    return [str(p).strip().replace("\\", "/").lstrip("/") for p in raw if isinstance(p, str) and p.strip()]


def _collect_unclaimed_py_paths(rel_paths: Sequence[str], claimed_globs: Sequence[str]) -> List[str]:
    """Return modified .py paths that do not match any declared claimed path glob."""
    from stigmerig.db_helpers import _match_segment_glob

    out: List[str] = []
    for rel in rel_paths:
        norm = rel.strip().replace("\\", "/").lstrip("/")
        if norm.endswith(".py") and not any(_match_segment_glob(norm, pat) for pat in claimed_globs):
            out.append(norm)
    return out


def _read_head_git_text(ws_root: Path, rel_path: str) -> Optional[str]:
    """Return file text at HEAD:<rel_path>, or None if missing in HEAD."""
    lines = _run_git_lines(ws_root, "show", f"HEAD:{rel_path}")
    return None if lines is None else "\n".join(lines)


def _record_collateral_audit(
    resolved_rig: Path,
    task_id: Optional[str],
    warnings: Sequence[Mapping[str, Any]],
) -> None:
    """Append non-blocking WORM audit row for collateral_edit_warn when audit.db exists."""
    import sqlite3

    if not task_id or not warnings or not (resolved_rig / "audit.db").is_file():
        return
    try:
        from stigmerig.db import StigmeRigDB

        summary = ", ".join(f"{w['path']}:{w['symbol']}(fan_in={w['fan_in']})" for w in warnings[:10])
        payload = json.dumps({"warnings": list(warnings), "summary": summary}, sort_keys=True)
        StigmeRigDB(rig_dir=resolved_rig).log_audit(
            task_id, "collateral_edit_warn", "gate", "warn", payload
        )
    except (OSError, ValueError, sqlite3.Error):
        return


def _resolve_sole_working_task_id(resolved_rig: Path) -> Optional[str]:
    """Return the task ID when exactly one working task has non-empty claimed_paths_json."""
    import sqlite3

    qdb = resolved_rig / "queue.db"
    if not qdb.is_file():
        return None
    try:
        conn = sqlite3.connect(f"file:{qdb}?mode=ro", uri=True, timeout=2.0)
    except sqlite3.Error:
        return None
    try:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(tasks)").fetchall()}
        if "claimed_paths_json" not in cols:
            return None
        rows = conn.execute(
            "SELECT id, claimed_paths_json FROM tasks WHERE status = 'working' AND claimed_paths_json IS NOT NULL"
        ).fetchall()
    except sqlite3.Error:
        return None
    finally:
        conn.close()
    matches: List[str] = []
    for tid, raw_json in rows:
        try:
            parsed = json.loads(raw_json)
        except (TypeError, json.JSONDecodeError):
            continue
        if isinstance(parsed, list) and any(str(p).strip() for p in parsed):
            matches.append(str(tid))
    return matches[0] if len(matches) == 1 else None


def _check_collateral_edits(
    ws_root: Path,
    resolved_rig: Path,
    rel_paths: Sequence[str],
    cfg: Mapping[str, Any],
    task_id: Optional[str],
    texts: Optional[Mapping[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Warn non-blockingly on unrequested exported-symbol edits in high-fan-in .py files."""
    if not rel_paths or not (ws_root / ".git").exists():
        return []
    effective_tid = task_id or _resolve_sole_working_task_id(resolved_rig)
    if not effective_tid:
        return []
    claimed = _read_task_claimed_paths(resolved_rig, effective_tid)
    unclaimed_py = _collect_unclaimed_py_paths(rel_paths, claimed) if claimed else []
    if not unclaimed_py:
        return []
    from stigmerig.topology import build_polyglot_topology, diff_exported_python_symbols, get_module_blast_radius

    scan_cfg = cfg.get("scan", {})
    graph, _ = build_polyglot_topology(
        ws_root,
        extra_pruned_dirs=scan_cfg.get("exclude_dirs", ()),
        sentinel_files=scan_cfg.get("sentinel_files", ()),
    )
    warnings: List[Dict[str, Any]] = []
    for rel in unclaimed_py:
        fan_in = len(get_module_blast_radius(graph, rel))
        if fan_in < 2:
            continue
        new_text = texts.get(rel) if texts is not None else None
        if new_text is None:
            try:
                new_text = (ws_root / rel).read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
        old_text = _read_head_git_text(ws_root, rel)
        for sym in diff_exported_python_symbols(old_text, new_text):
            warnings.append({
                "code": "collateral_edit_warn",
                "path": rel,
                "symbol": sym,
                "fan_in": fan_in,
                "message": f"Unrequested edit to exported symbol '{sym}' in high-fan-in module '{rel}' (fan_in={fan_in})",
            })
    if warnings:
        _record_collateral_audit(resolved_rig, effective_tid, warnings)
    return warnings


def _run_gate_clean_fast(resolved_rig: Path, mode: str, task_id: Optional[str]) -> Dict[str, Any]:
    """Fast-path truth table when working tree / staged set has zero changed files."""
    task = _load_task_row(resolved_rig, task_id)
    friction_matches: List[str] = []
    if task is not None:
        from stigmerig.traps_config import load_rig_config

        tags_cfg = load_rig_config(resolved_rig).get("high_friction_tags") or frozenset()
        t_tags = {t.strip().lower() for t in str(task.get("tags") or "").split(",") if t.strip()}
        friction_matches = [f"tag:{tag}" for tag in sorted(t_tags & set(tags_cfg))]
    gates = {"secrets": True, "traps": True, "health_diff": True, "test_lock": True, "high_friction": not friction_matches}
    return {"ok": True, "mode": mode, "scanned_files": 0, "gates": gates, "high_friction_matches": friction_matches, "violations": [], "next_action": _next_gate_action(True, friction_matches)}


def _run_gate_git_failure(mode: str) -> Dict[str, Any]:
    """Fail-closed truth table when git file enumeration errors or times out."""
    gates = {"secrets": True, "traps": True, "health_diff": True, "test_lock": True, "high_friction": True, "git_enum": False}
    viol = [{"gate": "git_enum", "path": ".", "line": 1, "message": "Git file enumeration failed or timed out"}]
    return {"ok": False, "mode": mode, "scanned_files": 0, "gates": gates, "high_friction_matches": [], "violations": viol, "next_action": _next_gate_action(False, ())}


def _emit_gate_tick(enabled: bool, idx: int, stage: str, t0: float) -> None:
    if enabled:
        ms = max(0.0, (time.perf_counter() - t0) * 1000.0)
        print(f"[gate {idx}/4] {stage} ({ms:.1f}ms)", file=sys.stderr, flush=True)


def _resolve_blob_cache_meta(
    ws_root: Path,
    resolved_rig: Path,
    *,
    entropy: bool = False,
) -> tuple[Path, str, str]:
    from stigmerig import __version__
    from stigmerig.gate_blob_cache import cache_file_path, compute_config_digest
    from stigmerig.traps_config import _load_traps_rig_defaults
    from stigmerig.traps_engine import discover_repo_trap_registries

    defaults = _load_traps_rig_defaults(resolved_rig)
    reg_override = defaults.get("registry_path")
    regs = (
        [reg_override]
        if reg_override is not None and reg_override.exists()
        else discover_repo_trap_registries(ws_root, resolved_rig)
    )
    scanners = (f"secrets:entropy={int(bool(entropy))}", "traps")
    config_digest = compute_config_digest(resolved_rig, trap_files=regs, baseline_files=(), scanners=scanners)
    return cache_file_path(resolved_rig), config_digest, __version__


def _split_blob_findings(
    findings: Sequence[Any],
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    sec_items: List[Dict[str, Any]] = []
    trap_items: List[Dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        if item.get("gate") == "secrets":
            sec_items.append(item)
        elif item.get("gate") == "traps":
            trap_items.append(item)
    return sec_items, trap_items


def _partition_blob_cache_hits(
    ws_root: Path,
    texts: Mapping[str, str],
    entries: Dict[str, Dict[str, Any]],
) -> tuple[
    Dict[str, str],
    Dict[str, str],
    Dict[str, tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
]:
    from stigmerig.gate_blob_cache import hash_blob_bytes, is_path_cache_eligible, touch_lru_entry

    eligible_hashes: Dict[str, str] = {}
    miss_texts: Dict[str, str] = {}
    by_rel: Dict[str, tuple[List[Dict[str, Any]], List[Dict[str, Any]]]] = {}
    for rel, content in texts.items():
        if not is_path_cache_eligible(rel, ws_root):
            miss_texts[rel] = content
            continue
        posix_rel = rel.replace("\\", "/")
        sha_hex = hash_blob_bytes(content.encode("utf-8", errors="ignore"))
        eligible_hashes[rel] = sha_hex
        entry = entries.get(posix_rel)
        if isinstance(entry, dict) and entry.get("sha256") == sha_hex and isinstance(entry.get("findings"), list):
            by_rel[rel] = _split_blob_findings(entry["findings"])
            touch_lru_entry(entries, posix_rel, entry)
        else:
            miss_texts[rel] = content
    return eligible_hashes, miss_texts, by_rel


def _scan_and_record_blob_misses(
    ws_root: Path,
    resolved_rig: Path,
    cfg: Mapping[str, Any],
    miss_bundle: tuple[Mapping[str, str], Mapping[str, str], Dict[str, Dict[str, Any]]],
    by_rel: Dict[str, tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
    *,
    entropy: bool = False,
) -> None:
    from stigmerig.gate_blob_cache import touch_lru_entry

    miss_texts, eligible_hashes, entries = miss_bundle
    if not miss_texts:
        return
    miss_sec = _scan_texts_for_secrets(miss_texts, cfg, (), entropy=entropy)
    miss_trap, _ = _scan_texts_for_traps(ws_root, resolved_rig, miss_texts, cfg)
    sec_by_rel: Dict[str, List[Dict[str, Any]]] = {}
    trap_by_rel: Dict[str, List[Dict[str, Any]]] = {}
    for v in miss_sec:
        sec_by_rel.setdefault(str(v.get("path", "")), []).append(v)
    for v in miss_trap:
        trap_by_rel.setdefault(str(v.get("path", "")), []).append(v)
    for rel in miss_texts:
        file_sec = sec_by_rel.get(rel, [])
        file_trap = trap_by_rel.get(rel, [])
        by_rel[rel] = (file_sec, file_trap)
        if rel in eligible_hashes:
            posix_rel = rel.replace("\\", "/")
            touch_lru_entry(
                entries,
                posix_rel,
                {"sha256": eligible_hashes[rel], "findings": [*file_sec, *file_trap]},
            )


def _collect_ordered_findings(
    texts: Mapping[str, str],
    env_viols: Sequence[Dict[str, Any]],
    by_rel: Mapping[str, tuple[List[Dict[str, Any]], List[Dict[str, Any]]]],
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    sec_viols: List[Dict[str, Any]] = list(env_viols)
    trap_viols: List[Dict[str, Any]] = []
    for rel in texts:
        f_sec, f_trap = by_rel.get(rel, ([], []))
        sec_viols.extend(f_sec)
        trap_viols.extend(f_trap)
    return sec_viols, trap_viols


def _run_gate_content_scans(
    ws_root: Path,
    resolved_rig: Path,
    rel_paths: List[str],
    cfg: Mapping[str, Any],
    *,
    opts: tuple[str, bool, bool, bool, bool],
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]], int, Optional[Dict[str, str]]]:
    from stigmerig.gate_blob_cache import is_cache_bypassed

    mode, progress, entropy, no_cache, release_check = opts
    t_s = time.perf_counter()
    if mode == "full":
        sec_viols, trap_viols, scanned_n = _scan_full_secrets_and_traps(ws_root, resolved_rig, cfg, entropy=entropy)
        _emit_gate_tick(progress, 1, "secrets", t_s)
        _emit_gate_tick(progress, 2, "traps", t_s)
        return sec_viols, trap_viols, scanned_n, None
    texts, env_viols = _read_candidate_texts(ws_root, rel_paths, cfg)
    if is_cache_bypassed(no_cache=no_cache, release_check=release_check):
        sec_viols = _scan_texts_for_secrets(texts, cfg, env_viols, entropy=entropy)
        trap_viols, _ = _scan_texts_for_traps(ws_root, resolved_rig, texts, cfg)
    else:
        from stigmerig.gate_blob_cache import load_blob_cache, save_blob_cache

        blob_meta = _resolve_blob_cache_meta(ws_root, resolved_rig, entropy=entropy)
        entries = load_blob_cache(*blob_meta)
        eligible_hashes, miss_texts, by_rel = _partition_blob_cache_hits(ws_root, texts, entries)
        _scan_and_record_blob_misses(
            ws_root, resolved_rig, cfg, (miss_texts, eligible_hashes, entries), by_rel, entropy=entropy
        )
        stale_keys = [k for k in entries if k not in eligible_hashes]
        for k in stale_keys:
            entries.pop(k, None)
        if miss_texts or stale_keys:
            save_blob_cache(*blob_meta, entries)
        sec_viols, trap_viols = _collect_ordered_findings(texts, env_viols, by_rel)
    _emit_gate_tick(progress, 1, "secrets", t_s)
    _emit_gate_tick(progress, 2, "traps", t_s)
    return sec_viols, trap_viols, len(texts), texts


def _run_policy_gate(resolved_rig: Path, enabled: bool) -> Optional[Mapping[str, Any]]:
    if not enabled:
        return None
    from stigmerig.policy import validate_rig_policy

    return validate_rig_policy(resolved_rig)


def _build_policy_gate_payload(policy_res: Mapping[str, Any]) -> tuple[bool, Dict[str, Any], List[Dict[str, Any]]]:
    status = str(policy_res.get("status") or "FAIL")
    exit_code = int(policy_res.get("exit_code", 1))
    policy_ok = (policy_res.get("ok") is True) and (status != "FAIL") and (exit_code == 0)
    clean_issues: List[Dict[str, Any]] = []
    viols: List[Dict[str, Any]] = []
    for item in policy_res.get("issues") or ():
        lvl = str(item.get("level") or "WARN")
        code = str(item.get("code") or "policy_issue")
        field = str(item.get("field") or "rig.json")
        clean_issues.append({"level": lvl, "code": code, "field": field})
        if lvl == "FAIL":
            viols.append({"gate": "policy", "path": ".stigmerig/rig.json", "line": 1, "message": f"{code} ({field})"})
    if not policy_ok and not viols:
        viols.append({"gate": "policy", "path": ".stigmerig/rig.json", "line": 1, "message": "policy_check_failed (rig.json)"})
    meta = {
        "ok": policy_ok,
        "status": status,
        "exit_code": exit_code,
        "rig_json": bool(policy_res.get("rig_json", False)),
        "summary": dict(policy_res.get("summary") or {}),
        "issues": clean_issues,
    }
    return policy_ok, meta, viols


def _attach_policy_check(report: Dict[str, Any], policy_res: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    if policy_res is None:
        return report
    policy_ok, meta, p_viols = _build_policy_gate_payload(policy_res)
    gates = dict(report.get("gates") or {})
    gates["policy"] = policy_ok
    viols = [*(report.get("violations") or ()), *p_viols]
    ok = bool(report.get("ok", False)) and policy_ok
    report["gates"] = gates
    report["policy"] = meta
    report["violations"] = viols
    report["ok"] = ok
    report["next_action"] = _next_gate_action(ok, list(report.get("high_friction_matches") or ()))
    return report


def _load_gate_cfg(
    resolved_rig: Path,
    mode: str,
    policy_res: Optional[Mapping[str, Any]],
) -> tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    from stigmerig.traps_config import load_rig_config

    if policy_res is not None:
        codes = {str(i.get("code") or "") for i in (policy_res.get("issues") or ())}
        if not policy_res.get("rig_json") and (codes & {"policy_symlink_blocked", "invalid_rig_json"}):
            return None, _attach_policy_check(_run_gate_clean_fast(resolved_rig, mode, None), policy_res)
    try:
        return load_rig_config(resolved_rig), None
    except ValueError:
        if policy_res is not None:
            return None, _attach_policy_check(_run_gate_clean_fast(resolved_rig, mode, None), policy_res)
        raise


def _parse_gate_cache_opts(cache_opts: Dict[str, Any]) -> tuple[bool, bool]:
    """Extract optional no_cache and release_check kwargs while rejecting unknown keys."""
    no_cache = bool(cache_opts.pop("no_cache", False))
    release_check = bool(cache_opts.pop("release_check", False))
    if cache_opts:
        unexpected = ", ".join(sorted(cache_opts))
        raise TypeError(f"run_gate() got unexpected keyword argument(s): {unexpected}")
    return no_cache, release_check


def _build_gate_report(
    mode: str,
    scanned_n: int,
    viol_groups: tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]],
    friction_matches: List[str],
    collateral_warns: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Assemble structured gate report dictionary from individual check results."""
    sec_viols, trap_viols, health_viols, lock_viols = viol_groups
    gates = {
        "secrets": not sec_viols,
        "traps": not trap_viols,
        "health_diff": not health_viols,
        "test_lock": not lock_viols,
        "high_friction": not friction_matches,
    }
    ok = gates["secrets"] and gates["traps"] and gates["health_diff"] and gates["test_lock"]
    report: Dict[str, Any] = {
        "ok": ok,
        "mode": mode,
        "scanned_files": scanned_n,
        "gates": gates,
        "high_friction_matches": friction_matches,
        "violations": [*sec_viols, *trap_viols, *health_viols, *lock_viols],
        "next_action": _next_gate_action(ok, friction_matches),
    }
    if collateral_warns:
        report["collateral_edit_warn"] = collateral_warns
    return report


def run_gate(
    rig_dir: Path | str,
    *,
    mode: str = "changed",
    task_id: Optional[str] = None,
    progress: bool = False,
    entropy: bool = False,
    policy_check: bool = False,
    **cache_opts: Any,
) -> Dict[str, Any]:
    """Run unified single-process StigmeRig gate and return structured truth table."""
    no_cache, release_check = _parse_gate_cache_opts(cache_opts)
    resolved_rig = Path(rig_dir).resolve()
    ws_root = resolved_rig.parent.resolve()
    policy_res = _run_policy_gate(resolved_rig, policy_check)
    if mode != "full":
        rel_paths = _collect_mode_paths(ws_root, mode)
        if rel_paths is None:
            return _attach_policy_check(_run_gate_git_failure(mode), policy_res)
        if not rel_paths:
            return _attach_policy_check(_run_gate_clean_fast(resolved_rig, mode, task_id), policy_res)
    else:
        rel_paths = _collect_mode_paths(ws_root, "changed")
        if rel_paths is None:
            return _attach_policy_check(_run_gate_git_failure(mode), policy_res)

    cfg, early_fail = _load_gate_cfg(resolved_rig, mode, policy_res)
    if early_fail is not None or cfg is None:
        return early_fail  # type: ignore[return-value]
    task = _load_task_row(resolved_rig, task_id)
    sec_viols, trap_viols, scanned_n, texts = _run_gate_content_scans(
        ws_root, resolved_rig, rel_paths, cfg, opts=(mode, progress, entropy, no_cache, release_check)
    )
    t_h = time.perf_counter()
    health_viols = _check_health_diff_gate(ws_root, cfg, None if mode == "full" else rel_paths, texts)
    _emit_gate_tick(progress, 3, "health_diff", t_h)
    t_l = time.perf_counter()
    lock_viols = _check_test_lock_gate(ws_root, mode, rel_paths, cfg, task)
    _emit_gate_tick(progress, 4, "test_lock", t_l)
    friction_matches = _check_high_friction(rel_paths, cfg, task)
    collateral_warns = (
        _check_collateral_edits(ws_root, resolved_rig, rel_paths, cfg, task_id, texts)
        if mode != "full"
        else []
    )
    report = _build_gate_report(
        mode, scanned_n, (sec_viols, trap_viols, health_viols, lock_viols), friction_matches, collateral_warns
    )
    return _attach_policy_check(report, policy_res)


def build_gate_receipt(
    report: Mapping[str, Any],
    *,
    source: str = "fresh",
    head_sha: str = "",
    working_tree_digest: str = "",
) -> Dict[str, Any]:
    """Build a schema_version=1 gate receipt with provenance from a run_gate report."""
    gates = report.get("gates") or {}
    return {
        "schema_version": SCHEMA_VERSION,
        "source": source,
        "head_sha": head_sha,
        "working_tree_digest": working_tree_digest,
        "secrets": bool(gates.get("secrets", False)),
        "traps": bool(gates.get("traps", False)),
        "health_diff": bool(gates.get("health_diff", False)),
        "test_lock": bool(gates.get("test_lock", False)),
        "high_friction": bool(gates.get("high_friction", False)),
        "scanned_files": int(report.get("scanned_files", 0)),
        "checked_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _read_cached_gate_receipt(
    cache_path: Path,
    mode: str,
    task_id: Optional[str],
    head_sha: str,
    tree_digest: str,
) -> Optional[Dict[str, Any]]:
    from stigmerig.db import _is_link_or_junction

    if not cache_path.is_file() or _is_link_or_junction(cache_path):
        return None
    try:
        from stigmerig.safe_io import read_regular_nonlink_json

        raw = read_regular_nonlink_json(cache_path)
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    if (
        raw.get("mode") == mode
        and raw.get("task_id") == task_id
        and raw.get("head_sha") == head_sha
        and raw.get("working_tree_digest") == tree_digest
        and raw.get("ok") is True
        and isinstance(raw.get("receipt"), dict)
    ):
        receipt = dict(raw["receipt"])
        receipt["source"] = "cache"
        return receipt
    return None


def run_gate_cached(
    rig_dir: Path | str,
    *,
    mode: str = "changed",
    task_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Return a fresh or tree-SHA cached gate receipt for --gate-receipt auto."""
    from stigmerig.db import _atomic_write_text, _is_link_or_junction
    from stigmerig.gitops import compute_working_tree_digest

    resolved_rig = Path(rig_dir).resolve()
    ws_root = resolved_rig.parent.resolve()
    head_sha, tree_digest = compute_working_tree_digest(ws_root) if (ws_root / ".git").exists() else ("", "")
    cache_path = resolved_rig / "gate_cache.json"
    if cached := _read_cached_gate_receipt(cache_path, mode, task_id, head_sha, tree_digest):
        return cached
    report = run_gate(resolved_rig, mode=mode, task_id=task_id)
    receipt = build_gate_receipt(report, source="fresh", head_sha=head_sha, working_tree_digest=tree_digest)
    if report.get("ok") and not _is_link_or_junction(cache_path):
        _atomic_write_text(
            cache_path,
            json.dumps(
                {
                    "mode": mode,
                    "task_id": task_id,
                    "head_sha": head_sha,
                    "working_tree_digest": tree_digest,
                    "ok": True,
                    "receipt": receipt,
                }
            ),
        )
    return receipt


_RED_RUNNER_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("go", (r"(?m)^---[ \t]+FAIL:[ \t]+\S+", r"(?m)^FAIL\t\S+")),
    ("cargo", (r"(?m)^test[ \t]+\S+[ \t]+\.\.\.[ \t]+FAILED[ \t]*$", r"(?m)^test result:[ \t]+FAILED\.")),
    ("vitest", (r"(?m)^[ \t]*FAIL[ \t]+\S+[ \t]+>", r"(?m)^[ \t]*Tests?[ \t]+[1-9]\d*[ \t]+failed\b")),
    ("pytest", (r"(?m)^FAILED[ \t]+\S+", r"(?m)^=*[ \t]*(?<![-\d])[1-9]\d*[ \t]+failed(?:[ \t]+in[ \t]+|,|[ \t]*$)", r"(?m)^ERROR[ \t]+collecting[ \t]+")),
)
_PASS_ONLY_PATTERNS: tuple[str, ...] = (
    r"(?m)^=*[ \t]*\d+[ \t]+passed\b",
    r"(?m)^PASS[ \t]*$",
    r"(?m)^ok[ \t]+\S+",
    r"(?m)^test result:[ \t]+ok\.",
    r"(?m)^[ \t]*Tests?[ \t]+\d+[ \t]+passed\b",
)
_ANSI_ESC_RE = r"\x1b\[[0-9;?]*[A-Za-z]"
_PY_MOD_NAME_RE = r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*"
_IMPORT_ERR_RE = r"(?:ModuleNotFoundError|ImportError):[ \t]+No module named ['\"]([^'\"]+)['\"]"
_NONZERO_FAIL_WORD_RE = r"(?<![-\d])[1-9]\d*[ \t]+failed\b"


def _has_sentinel_ancestor(path: Path) -> bool:
    return _safe_has_sentinel(path)


def _module_exists_under_root(ws_root: Path, mod_name: str) -> bool:
    import re
    from stigmerig.safe_io import is_reparse_or_junction

    if not re.fullmatch(_PY_MOD_NAME_RE, mod_name):
        return False
    rel = Path(*mod_name.split("."))
    for base in (ws_root / "src", ws_root):
        try:
            base_resolved = base.resolve()
        except OSError:
            continue
        for cand in (base / f"{rel}.py", base / rel / "__init__.py"):
            if is_reparse_or_junction(cand):
                continue
            try:
                if cand.resolve().is_relative_to(base_resolved) and cand.is_file():
                    return True
            except OSError:
                continue
    return False


def _detect_red_runner(text: str, runner: str) -> Optional[str]:
    import re

    wanted = runner.strip().lower()
    if wanted != "auto":
        for name, pats in _RED_RUNNER_PATTERNS:
            if name == wanted:
                return name if any(re.search(p, text) for p in pats) else None
        return None
    for name, pats in _RED_RUNNER_PATTERNS:
        if any(re.search(p, text) for p in pats):
            return name
    return None


def _find_existing_import_error(text: str, ws_root: Optional[Path]) -> Optional[str]:
    import re

    if ws_root is None:
        return None
    for match in re.finditer(_IMPORT_ERR_RE, text):
        mod_name = match.group(1).strip()
        if mod_name and _module_exists_under_root(ws_root, mod_name):
            return mod_name
    return None


def _read_red_receipt_safe(target: Path, ws_root: Optional[Path]) -> Tuple[Optional[str], Optional[str]]:
    from stigmerig.safe_io import has_ancestor_reparse_link, read_regular_nonlink_text

    if has_ancestor_reparse_link(target):
        return None, "receipt traverses a symlink or junction"
    if _has_sentinel_ancestor(target):
        return None, "receipt lies inside a sentinel-protected directory"
    if ws_root is not None:
        try:
            if not target.resolve().is_relative_to(ws_root.resolve()):
                return None, "receipt path escapes workspace root"
        except OSError as exc:
            return None, f"invalid receipt path: {type(exc).__name__}"
    try:
        raw = read_regular_nonlink_text(target, max_bytes=2 * 1024 * 1024, errors="strict")
    except ValueError as exc:
        return None, str(exc)
    except OSError as exc:
        return None, f"receipt unreadable: {type(exc).__name__}"
    return raw, None


def validate_red_receipt(
    receipt_path: str | Path,
    *,
    runner: str = "auto",
    ws_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Validate a Red-First failing test receipt across pytest, go, cargo, and vitest."""
    import re
    import shlex

    target = Path(receipt_path)
    norm_runner = str(runner or "auto").strip().lower()
    hint = f"stigmerig gate --verify-red={shlex.quote(str(target))} --runner {shlex.quote(norm_runner)}"
    if norm_runner not in ("auto", "pytest", "go", "cargo", "vitest"):
        return {"ok": False, "valid_red": False, "runner": norm_runner, "path": str(target), "reason": f"unsupported runner: {norm_runner}", "next_command": hint}
    raw_text, read_err = _read_red_receipt_safe(target, ws_root)
    if read_err is not None or raw_text is None:
        return {"ok": False, "valid_red": False, "runner": norm_runner, "path": str(target), "reason": read_err or "receipt unreadable", "next_command": hint}
    text = re.sub(_ANSI_ESC_RE, "", raw_text.replace("\r\n", "\n").replace("\r", "\n"))
    if not text.strip():
        return {"ok": False, "valid_red": False, "runner": norm_runner, "path": str(target), "reason": "receipt is empty", "next_command": hint}
    detected = _detect_red_runner(text, norm_runner)
    if detected is None:
        has_pass = any(re.search(p, text) for p in _PASS_ONLY_PATTERNS)
        has_fail = bool(re.search(_NONZERO_FAIL_WORD_RE, text))
        reason = "passing-only receipt (no failure found)" if (has_pass and not has_fail) else f"no {norm_runner} failure signature found"
        return {"ok": False, "valid_red": False, "runner": norm_runner, "path": str(target), "reason": reason, "next_command": hint}
    if bad_mod := _find_existing_import_error(text, ws_root):
        return {"ok": False, "valid_red": False, "runner": detected, "path": str(target), "reason": f"ImportError targets existing module '{bad_mod}'", "next_command": hint}
    return {"ok": True, "valid_red": True, "runner": detected, "path": str(target), "reason": "valid failing test receipt", "next_command": hint}


def _format_red_receipt_cowan(result: Mapping[str, Any]) -> str:
    """Render Cowan-capped (<=4 lines) Red-First verification summary with quoted hint."""
    status = "PASS" if result.get("ok") else "FAIL"
    lines = [
        f"RED-RECEIPT [{status}] runner={_clean_gate_line(result.get('runner', 'auto'))}",
        f"  Reason: {_clean_gate_line(result.get('reason', 'unknown'))}",
    ]
    if not result.get("ok"):
        lines.append(f"  Fix: {_clean_gate_line(result.get('next_command', 'stigmerig gate --verify-red <file>'))}")
    return "\n".join(lines[:4])


def add_gate_parser(subparsers: Any) -> argparse.ArgumentParser:
    """Register `stigmerig gate` subcommand on the CLI parser."""
    p_gate = subparsers.add_parser("gate", help="Run unified secrets, traps, health, test-lock, and Red-First receipt gate")
    grp = p_gate.add_mutually_exclusive_group()
    for flag, opts in (
        ("--changed", {"action": "store_true", "default": False, "help": "Check working-tree changed and untracked files (default)"}),
        ("--staged", {"action": "store_true", "default": False, "help": "Check git-staged files only"}),
        ("--full", {"action": "store_true", "default": False, "help": "Scan configured default_targets with warm cache"}),
        ("--verify-red", {"default": None, "dest": "verify_red", "help": "Validate a Red-First failing test receipt file"}),
    ):
        grp.add_argument(flag, **opts)
    ci_grp = p_gate.add_mutually_exclusive_group()
    ci_grp.add_argument("--ci-record", action="store_true", default=False, dest="ci_record", help="Write Stage 1 local ci_verified WORM audit receipt")
    ci_grp.add_argument("--ci-watch", action="store_true", default=False, dest="ci_watch", help="Watch GitHub CI run for ref and record ci_verified on green")
    for flag, opts in (
        ("--provider", {"default": "local", "choices": ("local",), "help": "CI receipt provider for --ci-record (default: local)"}),
        ("--ref", {"default": "", "help": "Commit SHA or git ref for --ci-watch"}),
        ("--timeout", {"type": float, "default": 1200.0, "help": "Polling timeout in seconds for --ci-watch (default: 1200)"}),
        ("--agent", {"default": None, "help": "Verifier identity recorded on ci_verified receipts"}),
        ("--runner", {"default": "auto", "choices": ("auto", "pytest", "go", "cargo", "vitest"), "help": "Test runner format for --verify-red (default: auto)"}),
        ("--task", {"default": None, "help": "Optional task ID for test-lock and high-friction tag checks"}),
        ("--json", {"action": "store_true", "default": False, "help": "Emit structured JSON truth table"}),
        ("--compact", {"action": "store_true", "default": False, "help": "Emit single-line compact JSON (requires --json)"}),
        ("--progress", {"action": "store_true", "default": False, "help": "Emit Doherty stage ticks to stderr without polluting JSON stdout"}),
        ("--entropy", {"action": "store_true", "default": False, "help": "Enable opt-in Shannon-entropy DLP scanning (isolated cache key)"}),
        ("--policy-check", {"action": "store_true", "default": False, "dest": "policy_check", "help": "Include read-only rig.json policy validation in gate verdict"}),
        ("--no-cache", {"action": "store_true", "default": False, "dest": "no_cache", "help": "Bypass reading and writing the per-file gate blob cache"}),
    ):
        p_gate.add_argument(flag, **opts)
    return p_gate


def _gate_cell_status(gates: Mapping[str, Any], report: Mapping[str, Any], name: str) -> str:
    if name == "policy":
        return str((report.get("policy") or {}).get("status") or ("PASS" if gates[name] else "FAIL"))
    return "PASS" if gates[name] else ("WARN" if name == "high_friction" else "FAIL")


_GATE_FIX_HINTS: tuple[tuple[str, str], ...] = (
    ("secrets", "stigmerig secrets scan --entropy"),
    ("traps", "stigmerig traps scan --staged"),
    ("health_diff", "stigmerig health diff"),
    ("test_lock", "stigmerig task list --json"),
    ("policy", "stigmerig policy check --strict"),
)


def _suggest_gate_fix_command(report: Mapping[str, Any]) -> str:
    import shlex

    gates = report.get("gates") or {}
    for key, cmd in _GATE_FIX_HINTS:
        if key in gates and not gates[key]:
            return cmd
    mode = str(report.get("mode") or "changed")
    flag = "--staged" if mode == "staged" else ("--full" if mode == "full" else "--changed")
    return f"stigmerig gate {shlex.quote(flag)} --json"


def format_gate_blocked_cowan(report: Mapping[str, Any]) -> str:
    """Render Cowan-capped (<=4 lines) blocked-gate summary with one copyable fix command."""
    gates = report.get("gates") or {}
    status = "PASS" if report.get("ok") else "FAIL"
    all_keys = ("secrets", "traps", "health_diff", "test_lock", "high_friction", "policy")
    keys = [k for k in all_keys if k in gates]
    cells = " | ".join(f"{k}={_gate_cell_status(gates, report, k)}" for k in keys)
    lines = [f"GATE [{status}] mode={_clean_gate_line(report.get('mode', 'changed'))} files={report.get('scanned_files', 0)}", f"  {cells}"]
    violations = list(report.get("violations") or ())
    if violations:
        top = violations[0]
        extra = f" (+{len(violations) - 1} more)" if len(violations) > 1 else ""
        detail = _clean_gate_line(f"[{top.get('gate')}] {top.get('path')}:{top.get('line')} - {top.get('message')}{extra}")
        lines.append(f"  {detail}")
    if not report.get("ok"):
        lines.append(f"  Fix: {_suggest_gate_fix_command(report)}")
    else:
        lines.append(f"  Next: {_clean_gate_line(report.get('next_action', 'ok'))}")
    return "\n".join(lines[:4])


def _format_gate_text(report: Mapping[str, Any]) -> str:
    """Render Cowan-capped (<=4 lines) human-readable truth table for `stigmerig gate`."""
    return format_gate_blocked_cowan(report)


def _load_gate_rig_cfg(rig_dir: Path) -> Dict[str, Any]:
    from stigmerig.safe_io import read_regular_nonlink_json

    cfg_path = rig_dir / "rig.json"
    if not cfg_path.is_file():
        return {}
    try:
        return read_regular_nonlink_json(cfg_path)
    except (OSError, ValueError):
        return {}


def _git_capture(ws_root: Path, *git_args: str) -> tuple[int, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    try:
        proc = subprocess.run(
            ["git", *git_args], cwd=str(ws_root), env=env, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=10, check=False,
        )
        return proc.returncode, (proc.stdout or "").strip()
    except (OSError, subprocess.TimeoutExpired):
        return 2, ""


def _record_ci_audit_row(rig_dir: Path, task_id: str, agent: str, receipt: Mapping[str, Any]) -> str:
    import json
    from stigmerig.db import StigmeRigDB

    payload = json.dumps(dict(receipt), sort_keys=True, separators=(",", ":"))
    return StigmeRigDB(rig_dir).log_audit(
        task_id=task_id,
        action="ci_verified",
        agent=agent,
        verification_status="verified",
        payload=payload,
    )


def run_gate_ci_record(rig_dir: Path, provider: str = "local", agent: Optional[str] = None) -> Dict[str, Any]:
    """Write a Stage 1 fail-closed local ci_verified WORM audit receipt."""
    from datetime import datetime, timezone
    from stigmerig.policy import ci_policy, reject_local_receipt

    eff_agent = str(agent or "").strip()
    if not eff_agent:
        return {"ok": False, "exit_code": 2, "provider": provider, "error": "--agent is required for --ci-record", "fix": "Pass --agent <verifier-id>"}
    cfg = _load_gate_rig_cfg(rig_dir)
    if reject_local_receipt(cfg, provider):
        return {
            "ok": False,
            "exit_code": 2,
            "provider": provider,
            "error": "local CI receipts are rejected by enterprise/require_remote policy",
            "fix": "Use 'stigmerig gate --ci-watch' instead",
        }
    ws_root = Path(rig_dir).resolve().parent
    if ci_policy(cfg).get("require_clean_tree", True):
        rc_st, st_out = _git_capture(ws_root, "status", "--porcelain")
        dirty_lines = [
            line for line in (st_out or "").splitlines()
            if line.strip() not in ("?? .stigmerig/", "?? .stigmerig")
        ]
        if rc_st != 0 or dirty_lines:
            return {"ok": False, "exit_code": 2, "provider": provider, "error": "working tree must be clean for --ci-record", "fix": "Commit or stash changes before recording CI receipt"}
    rc_h, head_sha = _git_capture(ws_root, "rev-parse", "HEAD")
    rc_t, tree_sha = _git_capture(ws_root, "rev-parse", "HEAD^{tree}")
    if rc_h != 0 or rc_t != 0 or not head_sha or not tree_sha:
        return {"ok": False, "exit_code": 2, "provider": provider, "error": "unable to resolve HEAD or tree SHA", "fix": "Run inside a git repository with at least one commit"}
    run_id = f"local-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    receipt = {"head_sha": head_sha, "tree_sha": tree_sha, "run_id": run_id, "provider": provider, "verifier_id": eff_agent}
    entry_hash = _record_ci_audit_row(rig_dir, "CI-LOCAL", eff_agent, receipt)
    return {"ok": True, "exit_code": 0, "provider": provider, "receipt": receipt, "entry_hash": entry_hash}


def run_gate_ci_watch(rig_dir: Path, ref: str = "", timeout_s: float = 1200.0, agent: Optional[str] = None) -> Dict[str, Any]:
    """Run Stage 2 GitHub CI watcher and append ci_verified WORM row on green."""
    from stigmerig.ci_watch import watch_github_ci
    from stigmerig.policy import ci_policy

    cfg = _load_gate_rig_cfg(rig_dir)
    cpol = ci_policy(cfg)
    ws_root = Path(rig_dir).resolve().parent
    res = watch_github_ci(
        ref=ref,
        repo=str(cpol.get("repo") or ""),
        workflows=cpol.get("required_workflows") or ("test.yml",),
        timeout_s=timeout_s,
        digest_max_bytes=int(cpol.get("digest_max_bytes", 2048)),
        cwd=ws_root,
    )
    if res.get("exit_code") != 0:
        return {**res, "provider": "github"}
    watched_sha = str(res.get("head_sha", "")).strip().lower()
    rc_h, cur_head = _git_capture(ws_root, "rev-parse", "HEAD")
    rc_t, tree_sha = _git_capture(ws_root, "rev-parse", "HEAD^{tree}")
    if rc_h != 0 or cur_head.lower() != watched_sha or rc_t != 0 or not tree_sha:
        return {
            "ok": False,
            "exit_code": 2,
            "status": "fail_closed",
            "provider": "github",
            "reason": "HEAD drift or unreadable tree_sha before recording ci_verified receipt",
            "head_sha": watched_sha,
            "run_id": str(res.get("run_id", "")),
            "digest": "",
        }
    eff_agent = str(agent or "").strip() or "ci/github"
    receipt = {
        "head_sha": watched_sha,
        "tree_sha": tree_sha,
        "run_id": str(res.get("run_id", "")),
        "provider": "github",
        "verifier_id": eff_agent,
    }
    entry_hash = _record_ci_audit_row(rig_dir, "CI-REMOTE", eff_agent, receipt)
    return {**res, "provider": "github", "receipt": receipt, "entry_hash": entry_hash}


def _emit_gate_json(payload: Mapping[str, Any], as_compact: bool) -> None:
    print(json.dumps(dict(payload), separators=(",", ":")) if as_compact else json.dumps(dict(payload), indent=2))


def _emit_ci_result(res: Mapping[str, Any], as_json: bool, as_compact: bool) -> int:
    if as_json:
        _emit_gate_json(res, as_compact)
    else:
        status = "PASS" if res.get("ok") else "FAIL"
        lines = [f"GATE-CI [{status}] provider={_clean_gate_line(res.get('provider', 'local'))}"]
        if res.get("ok"):
            rcpt = res.get("receipt") or {}
            lines.append(f"  run_id={_clean_gate_line(rcpt.get('run_id', ''))} head={_clean_gate_line(str(rcpt.get('head_sha', ''))[:12])}")
        else:
            lines.extend((f"  {_clean_gate_line(res.get('error') or res.get('reason') or 'ci gate failed')}", f"  Fix: {_clean_gate_line(res.get('fix', 'stigmerig gate --ci-watch'))}"))
        print("\n".join(lines[:4]))
    return int(res.get("exit_code", 0 if res.get("ok") else 2))


def run_gate_command(args: argparse.Namespace, rig_dir: Path) -> int:
    """Execute `stigmerig gate` CLI command and return process exit code."""
    as_compact, as_json = bool(getattr(args, "compact", False)), bool(getattr(args, "json", False))
    if as_compact and not as_json:
        raise ValueError("--compact requires --json")
    if bool(getattr(args, "ci_record", False)):
        return _emit_ci_result(run_gate_ci_record(rig_dir, provider=str(getattr(args, "provider", "local")), agent=getattr(args, "agent", None)), as_json, as_compact)
    if bool(getattr(args, "ci_watch", False)):
        return _emit_ci_result(run_gate_ci_watch(rig_dir, ref=str(getattr(args, "ref", "") or ""), timeout_s=float(getattr(args, "timeout", 1200.0)), agent=getattr(args, "agent", None)), as_json, as_compact)
    if (verify_red := getattr(args, "verify_red", None)) is not None:
        res = validate_red_receipt(verify_red, runner=str(getattr(args, "runner", "auto")), ws_root=Path(rig_dir).resolve().parent)
        _emit_gate_json(res, as_compact) if as_json else print(_format_red_receipt_cowan(res))
        return 0 if res["ok"] else 1
    mode = "staged" if getattr(args, "staged", False) else ("full" if getattr(args, "full", False) else "changed")
    report = run_gate(
        rig_dir, mode=mode, task_id=getattr(args, "task", None),
        progress=bool(getattr(args, "progress", False)), entropy=bool(getattr(args, "entropy", False)),
        policy_check=bool(getattr(args, "policy_check", False)), no_cache=bool(getattr(args, "no_cache", False)),
    )
    _emit_gate_json(report, as_compact) if as_json else print(_format_gate_text(report))
    return 0 if report["ok"] else 1
