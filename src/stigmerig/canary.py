"""Topology-aware affected-test selector (Contract Canary) for StigmeRig."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Sequence

_SMOKE_TESTS: tuple[str, ...] = ("tests/test_safe_io.py", "tests/test_output_budgets.py")


def _load_topology_adj(repo_root: Path) -> Dict[str, List[str]]:
    cache = repo_root / ".stigmerig" / "topology_cache.json"
    if not cache.is_file():
        return {}
    try:
        from stigmerig.safe_io import read_regular_nonlink_json

        doc = read_regular_nonlink_json(cache)
    except (OSError, ValueError):
        return {}
    adj = doc.get("adj")
    return adj if isinstance(adj, dict) else {}


def _reverse_blast_modules(changed_stems: set[str], adj: Dict[str, List[str]]) -> set[str]:
    impacted = set(changed_stems)
    if not adj:
        return impacted
    for mod, deps in adj.items():
        mod_stem = Path(str(mod)).stem
        if not isinstance(deps, list):
            continue
        if any(Path(str(d)).stem in changed_stems for d in deps):
            impacted.add(mod_stem)
    return impacted


def _existing_smoke_tests(tests_dir: Path) -> List[str]:
    return [rel for rel in _SMOKE_TESTS if (tests_dir.parent / rel).is_file()]


def select_affected_tests(changed_paths: Sequence[str | Path], repo_root: str | Path = ".") -> Dict[str, Any]:
    """Select minimal affected pytest files with deterministic fallback_reason metadata."""
    root = Path(repo_root).resolve()
    tests_dir = root / "tests"
    if not tests_dir.is_dir():
        return {"tests": [], "fallback_reason": "missing_tests_dir", "mode": "none"}

    all_tests = sorted(p.relative_to(root).as_posix() for p in tests_dir.glob("test_*.py"))
    stems = {Path(str(p)).stem for p in changed_paths if str(p).strip()}
    adj = _load_topology_adj(root)
    fallback_reason: str | None = None

    if adj:
        target_stems = _reverse_blast_modules(stems, adj)
        mode = "topology"
    else:
        target_stems = stems
        mode = "module_match"
        fallback_reason = "topology_cache_unavailable"

    matched = [
        rel for rel in all_tests
        if any(stem and stem in Path(rel).stem for stem in target_stems)
    ]
    if matched:
        smoke = _existing_smoke_tests(tests_dir)
        selected = sorted(set(matched) | set(smoke))
        return {"tests": selected, "fallback_reason": fallback_reason, "mode": mode}

    return {
        "tests": all_tests,
        "fallback_reason": "no_module_match_full_suite",
        "mode": "full_suite",
    }


def format_canary_json(changed_paths: Sequence[str | Path], repo_root: str | Path = ".") -> str:
    """Return JSON-formatted Contract Canary selection payload."""
    return json.dumps(select_affected_tests(changed_paths, repo_root), indent=2)
