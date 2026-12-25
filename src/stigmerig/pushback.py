"""Deterministic <150 ms preflight pushback tripwire engine for StigmeRig."""

from __future__ import annotations

from stigmerig.result_types import log_suppressed_error

import json
from pathlib import Path
import posixpath
import subprocess
import time
from typing import Any, Dict, List, Optional, Sequence

from stigmerig.db import StigmeRigDB, _atomic_write_text, _is_link_or_junction
from stigmerig.db_helpers import _GIT_ENV_STRIP, _match_segment_glob, load_rig_config
from stigmerig.gitops import compute_working_tree_digest
from stigmerig.rules import TripwireSignals, evaluate_pushback_tripwires
from stigmerig.topology import build_polyglot_topology, compute_topology_metrics, get_module_blast_radius

_PACKAGE_MARKERS: tuple[str, ...] = ("pyproject.toml", "package.json", "Cargo.toml", "go.mod")
_DEFAULT_TOPOLOGY_BUDGET_MS = 150.0


def find_nearest_package_root(repo_root: Path, rel_paths: Sequence[str]) -> Path:
    """Resolve the nearest enclosing package root above target paths, or repo_root."""
    root = repo_root.resolve()
    candidates: list[Path] = []
    for raw in rel_paths:
        clean = str(raw or "").strip().replace("\\", "/").lstrip("./")
        if not clean:
            continue
        cur = (root / clean).resolve()
        if not cur.is_relative_to(root):
            continue
        probe = cur if cur.is_dir() else cur.parent
        while probe != root and probe.is_relative_to(root):
            if any((probe / marker).is_file() for marker in _PACKAGE_MARKERS):
                candidates.append(probe)
                break
            probe = probe.parent
    if len(set(candidates)) == 1:
        return candidates[0]
    return root


def _read_recent_churn_files(repo_root: Path, rel_paths: Sequence[str]) -> list[str]:
    """Return target paths modified in git commits within the fixed 48h window."""
    if not rel_paths or not (repo_root / ".git").exists():
        return []
    import os

    clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "-c", "core.fsmonitor=false", "log", "--since=48 hours ago", "--name-only", "--pretty=format:"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=clean_env,
        timeout=5,
        check=False,
    )
    if proc.returncode != 0:
        return []
    recent = {ln.strip().replace("\\", "/") for ln in proc.stdout.splitlines() if ln.strip()}
    targets = {str(p).strip().replace("\\", "/").lstrip("./") for p in rel_paths if str(p).strip()}
    return sorted(recent & targets)


def _is_valid_topology_cache(cached: Any, pkg_key: str, tree_digest: str) -> bool:
    if not isinstance(cached, dict):
        return False
    if cached.get("pkg_root") != pkg_key or cached.get("working_tree_digest") != tree_digest:
        return False
    adj = cached.get("adj")
    if not isinstance(adj, dict) or not isinstance(cached.get("has_cycles"), bool):
        return False
    return all(isinstance(k, str) and isinstance(v, list) and all(isinstance(n, str) for n in v) for k, v in adj.items())


def _load_or_build_topology(
    rig_dir: Path,
    pkg_root: Path,
    tree_digest: str,
    budget_ms: float,
) -> tuple[Optional[Any], bool, bool]:
    """Return cached or freshly built polyglot topology, has_cycles, and over_budget flag."""
    cache_path = rig_dir / "topology_cache.json"
    pkg_key = str(pkg_root.resolve())
    if cache_path.is_file() and not _is_link_or_junction(cache_path):
        try:
            fresh_enough = bool(tree_digest) or (time.time() - cache_path.stat().st_mtime < 30.0)
            if fresh_enough:
                from stigmerig.safe_io import read_regular_nonlink_json

                cached = read_regular_nonlink_json(cache_path)
                if _is_valid_topology_cache(cached, pkg_key, tree_digest):
                    return cached["adj"], cached["has_cycles"], False
        except (OSError, ValueError) as exc:
            log_suppressed_error("pushback.topology_cache_read", exc)

    t0 = time.perf_counter()
    graph, _ = build_polyglot_topology(pkg_root)
    has_cycles = bool(compute_topology_metrics(graph).get("cycles"))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    adj = {node: sorted(graph.successors(node)) for node in sorted(graph.nodes())}
    if not _is_link_or_junction(rig_dir) and not _is_link_or_junction(cache_path):
        _atomic_write_text(
            cache_path,
            json.dumps(
                {
                    "pkg_root": pkg_key,
                    "working_tree_digest": tree_digest,
                    "has_cycles": has_cycles,
                    "adj": adj,
                }
            ),
        )
    return graph, has_cycles, elapsed_ms > budget_ms


def _blast_metrics_from_topology(
    topo: Any,
    pkg_root: Path,
    repo_root: Path,
    rel_paths: Sequence[str],
    has_cycles: bool = False,
) -> tuple[int, bool]:
    """Compute max blast radius across target paths and cycle presence."""
    if topo is None:
        return 0, has_cycles
    if isinstance(topo, dict):
        max_blast, _ = _blast_from_adj_dict(topo, pkg_root, repo_root, rel_paths)
        return max_blast, has_cycles
    max_blast = 0
    known_nodes = set(topo.nodes())
    for raw in rel_paths:
        rel_pkg = _to_pkg_rel(raw, repo_root, pkg_root)
        if rel_pkg and rel_pkg in known_nodes:
            max_blast = max(max_blast, len(get_module_blast_radius(topo, rel_pkg)))
    return max_blast, has_cycles


def _blast_from_adj_dict(
    adj: Dict[str, List[str]],
    pkg_root: Path,
    repo_root: Path,
    rel_paths: Sequence[str],
) -> tuple[int, bool]:
    rev: Dict[str, List[str]] = {}
    for src, dsts in adj.items():
        for dst in dsts:
            rev.setdefault(dst, []).append(src)
    max_blast = 0
    for raw in rel_paths:
        rel_pkg = _to_pkg_rel(raw, repo_root, pkg_root)
        if not rel_pkg:
            continue
        seen: set[str] = set()
        stack = list(rev.get(rel_pkg, ()))
        while stack:
            cur = stack.pop()
            if cur not in seen:
                seen.add(cur)
                stack.extend(rev.get(cur, ()))
        max_blast = max(max_blast, len(seen))
    return max_blast, False


def _to_pkg_rel(raw_path: str, repo_root: Path, pkg_root: Path) -> str:
    clean = str(raw_path or "").strip().replace("\\", "/").lstrip("./")
    if not clean:
        return ""
    try:
        return (repo_root / clean).resolve().relative_to(pkg_root.resolve()).as_posix()
    except ValueError:
        return clean


def _has_recent_checkpoint(repo_root: Path) -> bool:
    if not (repo_root / ".git").exists():
        return False
    import os

    clean_env = {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "-c", "core.fsmonitor=false", "tag", "--list", "checkpoint/*"],
        capture_output=True,
        text=True,
        env=clean_env,
        timeout=5,
        check=False,
    )
    return proc.returncode == 0 and bool(proc.stdout.strip())


def _check_active_task_contradiction(
    rig_dir: Path,
    rel_paths: Sequence[str],
    task_id: Optional[str],
) -> bool:
    """Return True if another active working/review task targets overlapping paths."""
    if not rel_paths or not (rig_dir / "queue.db").is_file():
        return False
    basenames = {Path(p).name for p in rel_paths if str(p).strip()}
    if not basenames:
        return False
    db = StigmeRigDB(rig_dir=rig_dir)
    with db.get_queue_conn() as conn:
        rows = conn.execute(
            "SELECT id, title, context_path FROM tasks WHERE status IN ('working', 'review')"
        ).fetchall()
    for row in rows:
        tid = str(row["id"] or "")
        if task_id and tid == task_id:
            continue
        blob = f"{row['title'] or ''} {row['context_path'] or ''}"
        if any(name in blob for name in basenames):
            return True
    return False


def _is_real_git_dir(path: Path) -> bool:
    """Return True when path/.git is a real directory (not a symlink, junction, or gitfile)."""
    git_entry = path / ".git"
    return git_entry.is_dir() and not _is_link_or_junction(git_entry)


def _find_nearest_git_root(repo_root: Path, norm_paths: Sequence[str]) -> Optional[Path]:
    """Return shared nested .git dir above ALL targets, repo_root if git-backed, or None."""
    root = repo_root.resolve()
    candidates: list[Optional[Path]] = []
    for raw in norm_paths:
        cur = (root / raw).resolve()
        if not cur.is_relative_to(root):
            candidates.append(None)
            continue
        probe = cur if cur.is_dir() else cur.parent
        found: Optional[Path] = None
        while probe != root and probe.is_relative_to(root):
            if _is_real_git_dir(probe):
                found = probe
                break
            probe = probe.parent
        candidates.append(found)
    if candidates and all(c is not None for c in candidates) and len(set(candidates)) == 1:
        return candidates[0]
    return root if _is_real_git_dir(root) else None


def _resolve_nested_git_context(
    repo_root: Path,
    pkg_root: Path,
    norm_paths: Sequence[str],
) -> tuple[Path, list[str]]:
    """Use nested .git root when repo_root is non-git and targets share one; otherwise repo_root."""
    root = repo_root.resolve()
    git_root = _find_nearest_git_root(root, norm_paths)
    if git_root is None and pkg_root != root and _is_real_git_dir(pkg_root):
        git_root = pkg_root.resolve()
    if git_root is None or git_root == root:
        return root, list(norm_paths)
    rel_list: list[str] = []
    for p in norm_paths:
        abs_p = (root / p).resolve()
        rel_list.append(abs_p.relative_to(git_root).as_posix() if abs_p.is_relative_to(git_root) else p)
    return git_root, rel_list


def _resolve_git_signals(
    repo_root: Path,
    pkg_root: Path,
    norm_paths: Sequence[str],
    touches_hf: bool,
) -> tuple[Optional[Path], list[str], Optional[str], Optional[str], bool]:
    resolved_git, git_rel_paths = _resolve_nested_git_context(repo_root, pkg_root, norm_paths)
    git_root: Optional[Path] = resolved_git if _is_real_git_dir(resolved_git) else None
    git_skipped: Optional[str] = None if git_root is not None else "no_git_root"
    git_root_rel = None if git_root is None else ("." if git_root == repo_root else git_root.relative_to(repo_root).as_posix())
    cp_root = repo_root if _is_real_git_dir(repo_root) else git_root
    hf_no_cp = bool(touches_hf and (cp_root is None or not _has_recent_checkpoint(cp_root)))
    return git_root, git_rel_paths, git_skipped, git_root_rel, hf_no_cp


def _normalize_target_path(raw: str) -> str:
    cleaned = posixpath.normpath(str(raw).strip().replace("\\", "/"))
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return "" if cleaned == "." else cleaned


def run_pushback_check(
    rig_dir: Path | str,
    paths: Sequence[str],
    *,
    new_subsystem: bool = False,
    task_id: Optional[str] = None,
    budget_ms: float = _DEFAULT_TOPOLOGY_BUDGET_MS,
) -> Dict[str, Any]:
    """Run deterministic pushback tripwires and record pushback_triggered when fired."""
    raw_rig = Path(rig_dir)
    if _is_link_or_junction(raw_rig):
        raise PermissionError(f"Refusing symlink or junction rig directory: {raw_rig}")
    resolved_rig = raw_rig.resolve()
    repo_root = resolved_rig.parent.resolve()
    norm_paths = [p for raw in paths if (p := _normalize_target_path(raw))]
    hf_globs = load_rig_config(resolved_rig).get("high_friction_globs") or ()
    touches_hf = any(_match_segment_glob(p, g) for p in norm_paths for g in hf_globs)

    pkg_root = find_nearest_package_root(repo_root, norm_paths)
    git_root, git_rel_paths, git_skipped, git_root_rel, hf_no_cp = _resolve_git_signals(
        repo_root, pkg_root, norm_paths, touches_hf
    )
    _, tree_digest = compute_working_tree_digest(git_root) if git_root is not None else ("", "")
    topo, cached_cycles, over_budget = _load_or_build_topology(resolved_rig, pkg_root, tree_digest, budget_ms)
    blast_count, has_cycles = (
        (0, False)
        if over_budget
        else _blast_metrics_from_topology(topo, pkg_root, git_root or repo_root, git_rel_paths, cached_cycles)
    )
    churn_files = _read_recent_churn_files(git_root, git_rel_paths) if git_root is not None else []
    verdict = evaluate_pushback_tripwires(
        TripwireSignals(
            blast_radius_count=blast_count,
            has_cycles=has_cycles,
            recent_churn_files=churn_files,
            contradicts_active_task=_check_active_task_contradiction(resolved_rig, norm_paths, task_id),
            high_friction_without_checkpoint=hf_no_cp,
            new_subsystem=new_subsystem,
        )
    )
    tripwires = [*verdict.tripwires, "topology_skipped"] if over_budget else list(verdict.tripwires)
    if verdict.triggered and (resolved_rig / "audit.db").is_file():
        StigmeRigDB(rig_dir=resolved_rig).log_audit(
            task_id=task_id or "PREFLIGHT", action="pushback_triggered", agent="pushback-engine",
            verification_status="triggered", payload=json.dumps({"tripwires": tripwires, "paths": norm_paths[:10]}),
        )
    return {
        "schema_version": verdict.schema_version, "triggered": verdict.triggered, "tripwires": tripwires,
        "recommended_action": verdict.recommended_action, "blast_radius_count": blast_count,
        "churn_files": churn_files, "topology_skipped": over_budget,
        "git_root_rel": git_root_rel, "git_skipped": git_skipped,
    }
