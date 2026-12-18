"""Single-process pre-submission gate aggregating secrets, traps, health, test-lock, and friction."""

from __future__ import annotations

import argparse
import datetime
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from stigmerig.rules import SCHEMA_VERSION

_GIT_ENV_STRIP = frozenset({
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_EXTERNAL_DIFF",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
})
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


def _collect_mode_paths(ws_root: Path, mode: str) -> Optional[List[str]]:
    """Collect relative POSIX file paths for changed/staged modes, or None on git failure."""
    rel_prefix = _resolve_git_rel_prefix(ws_root)
    if rel_prefix is None:
        return []
    if mode == "staged":
        lines = _run_git_lines(ws_root, "diff", "--no-ext-diff", "--cached", "--name-only", "--diff-filter=ACMR", "--", ".", *_GIT_EXCLUDES)
        return None if lines is None else _normalize_git_paths(lines, rel_prefix)
    clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
    try:
        proc = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "status", "--porcelain=v1", "-z", "-uall", "--", ".", *_GIT_EXCLUDES],
            cwd=str(ws_root), env=clean_env, capture_output=True, text=True, timeout=5, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return _normalize_git_paths(_parse_porcelain_z(proc.stdout), rel_prefix)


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
    """Reject symlinks/junctions, pruned directory parts, or sentinel-contained paths."""
    from stigmerig.leaks import _has_ancestor_sentinel, _is_link_or_junction, _path_in_pruned_parts

    if _is_link_or_junction(fpath) or not fpath.is_file():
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
) -> List[Dict[str, Any]]:
    """Scan in-memory file contents once against secret patterns."""
    from stigmerig.leaks import DEFAULT_SECRET_PATTERNS, SCANNABLE_EXTENSIONS

    extra = tuple(cfg.get("secrets", {}).get("extra_patterns", ()))
    patterns = (*DEFAULT_SECRET_PATTERNS, *extra)
    out = list(env_findings)
    for rel, content in texts.items():
        if Path(rel).suffix.lower() not in SCANNABLE_EXTENSIONS:
            continue
        for line_no, line_text in enumerate(content.splitlines(), start=1):
            for pat, desc in patterns:
                if pat.search(line_text):
                    out.append({"gate": "secrets", "path": rel, "line": line_no, "message": desc})
                    break
    return out


def _load_promoted_traps(regs: Sequence[Path]) -> List[Dict[str, Any]]:
    """Load promoted trap definitions from discovered registries without traps_cli."""
    import json

    by_id: Dict[str, Dict[str, Any]] = {}
    for reg_p in regs:
        try:
            raw = json.loads(reg_p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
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


def _scan_full_secrets_and_traps(ws_root: Path, rig_dir: Path, cfg: Mapping[str, Any]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], int]:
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
    ls_lines = _run_git_lines(ws_root, "ls-tree", "-r", "--name-only", "HEAD")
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


def run_gate(
    rig_dir: Path | str,
    *,
    mode: str = "changed",
    task_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Run unified single-process StigmeRig gate and return structured truth table."""
    resolved_rig = Path(rig_dir).resolve()
    ws_root = resolved_rig.parent.resolve()
    if mode != "full":
        rel_paths = _collect_mode_paths(ws_root, mode)
        if rel_paths is None:
            return _run_gate_git_failure(mode)
        if not rel_paths:
            return _run_gate_clean_fast(resolved_rig, mode, task_id)
    else:
        rel_paths = _collect_mode_paths(ws_root, "changed")
        if rel_paths is None:
            return _run_gate_git_failure(mode)

    from stigmerig.traps_config import load_rig_config

    cfg = load_rig_config(resolved_rig)
    task = _load_task_row(resolved_rig, task_id)
    if mode == "full":
        sec_viols, trap_viols, scanned_n = _scan_full_secrets_and_traps(ws_root, resolved_rig, cfg)
        texts = None
    else:
        texts, env_viols = _read_candidate_texts(ws_root, rel_paths, cfg)
        sec_viols = _scan_texts_for_secrets(texts, cfg, env_viols)
        trap_viols, scanned_n = _scan_texts_for_traps(ws_root, resolved_rig, texts, cfg)
        scanned_n = max(scanned_n, len(texts))

    health_viols = _check_health_diff_gate(ws_root, cfg, None if mode == "full" else rel_paths, texts)
    lock_viols = _check_test_lock_gate(ws_root, mode, rel_paths, cfg, task)
    friction_matches = _check_high_friction(rel_paths, cfg, task)
    all_viols = [*sec_viols, *trap_viols, *health_viols, *lock_viols]
    gates = {
        "secrets": not sec_viols,
        "traps": not trap_viols,
        "health_diff": not health_viols,
        "test_lock": not lock_viols,
        "high_friction": not friction_matches,
    }
    ok = gates["secrets"] and gates["traps"] and gates["health_diff"] and gates["test_lock"]
    return {
        "ok": ok,
        "mode": mode,
        "scanned_files": scanned_n,
        "gates": gates,
        "high_friction_matches": friction_matches,
        "violations": all_viols,
        "next_action": _next_gate_action(ok, friction_matches),
    }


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
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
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


def add_gate_parser(subparsers: Any) -> argparse.ArgumentParser:
    """Register `stigmerig gate` subcommand on the CLI parser."""
    p_gate = subparsers.add_parser("gate", help="Run unified secrets, traps, health, and test-lock gate")
    grp = p_gate.add_mutually_exclusive_group()
    grp.add_argument("--changed", action="store_true", default=False, help="Check working-tree changed and untracked files (default)")
    grp.add_argument("--staged", action="store_true", default=False, help="Check git-staged files only")
    grp.add_argument("--full", action="store_true", default=False, help="Scan configured default_targets with warm cache")
    p_gate.add_argument("--task", default=None, help="Optional task ID for test-lock and high-friction tag checks")
    p_gate.add_argument("--json", action="store_true", default=False, help="Emit structured JSON truth table")
    p_gate.add_argument("--compact", action="store_true", default=False, help="Emit single-line compact JSON (requires --json)")
    return p_gate


def _format_gate_text(report: Mapping[str, Any]) -> str:
    """Render concise human-readable 4-chunk truth table for `stigmerig gate`."""
    gates = report["gates"]
    status = "PASS" if report["ok"] else "FAIL"
    cells = " | ".join(f"{k}={'PASS' if gates[k] else ('WARN' if k == 'high_friction' else 'FAIL')}" for k in ("secrets", "traps", "health_diff", "test_lock", "high_friction"))
    lines = [f"GATE [{status}] mode={report['mode']} files={report['scanned_files']}", f"  {cells}"]
    for v in report.get("violations", ())[:15]:
        lines.append(f"  [{v.get('gate')}] {v.get('path')}:{v.get('line')} - {v.get('message')}")
    lines.append(f"  Next: {report['next_action']}")
    return "\n".join(lines)


def run_gate_command(args: argparse.Namespace, rig_dir: Path) -> int:
    """Execute `stigmerig gate` CLI command and return process exit code."""
    import json

    as_compact = bool(getattr(args, "compact", False))
    as_json = bool(getattr(args, "json", False))
    if as_compact and not as_json:
        raise ValueError("--compact requires --json")
    mode = "staged" if getattr(args, "staged", False) else ("full" if getattr(args, "full", False) else "changed")
    report = run_gate(rig_dir, mode=mode, task_id=getattr(args, "task", None))
    if as_json:
        print(json.dumps(report, separators=(",", ":")) if as_compact else json.dumps(report, indent=2))
    else:
        print(_format_gate_text(report))
    return 0 if report["ok"] else 1
