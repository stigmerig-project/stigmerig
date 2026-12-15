"""Unit tests for StigmeRig trap scan cache, fail-closed guards, matcher parity, and perf."""

from __future__ import annotations

import argparse
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Dict, List

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import traps_cache, traps_cli, traps_engine, traps_freshness, traps_packs  # noqa: E402
from stigmerig.traps_cache import (  # noqa: E402
    CACHE_SCHEMA_VERSION,
    _MAX_WALK_DEPTH,
    _cache_entry_valid,
    _walk_dir_scandir,
    audit_file_prepared,
    compute_config_sha,
    compute_registry_sha,
    fast_scan_paths,
    fast_walk_targets,
    load_scan_cache,
    prepare_traps,
    save_scan_cache,
)
from stigmerig.traps_cli import (  # noqa: E402
    _build_scan_cache_opts,
    add_traps_parser,
    run_traps_command,
)
from stigmerig.traps_engine import (  # noqa: E402
    MAX_FILE_SIZE,
    MAX_VIOLATIONS_PER_FILE,
    _fast_scan_hooks,
    _has_nested_quantifier_redos,
    _mask_rust_cfg_test_blocks,
    _safe_compile_trap_regex,
    audit_content_for_traps,
    audit_file,
    compile_glob_regex,
    discover_repo_trap_registries,
    is_target_applicable,
    load_promoted_traps,
    register_trap,
    seed_starter_traps,
    validate_trap_payload,
)
from stigmerig.traps_receipt import verify_appsec_receipt  # noqa: E402


def _parse_traps_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="stigmerig")
    subparsers = parser.add_subparsers(dest="command", required=True)
    add_traps_parser(subparsers)
    return parser.parse_args(["traps", *argv])


def _run_traps(argv: List[str], rig_dir: Path) -> tuple[int, str, str]:
    args = _parse_traps_args(argv)
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = run_traps_command(args, rig_dir)
    return rc, out.getvalue(), err.getvalue()


def _init_repo_with_traps(tmp_path: Path, *, pack: str = "python") -> tuple[Path, Path, Path]:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    rig_dir = repo / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "rig.json").write_text(json.dumps({"version": "1.0.0"}, indent=2), encoding="utf-8")
    reg_path = rig_dir / "traps.json"
    seed_starter_traps(reg_path, pack=pack, status="promoted")
    return repo, rig_dir, reg_path


def _install_audit_spy(monkeypatch: pytest.MonkeyPatch) -> List[Path]:
    audited: List[Path] = []
    orig_audit = traps_cache.audit_file_prepared

    def _spy(
        f_path: Path,
        rel_ctx: tuple[str, bool],
        prepared_traps: Any,
        hooks: Any,
    ) -> List[Dict[str, Any]]:
        audited.append(Path(f_path))
        return orig_audit(f_path, rel_ctx, prepared_traps, hooks)

    monkeypatch.setattr(traps_cache, "audit_file_prepared", _spy)
    return audited


def test_scan_cache_hit_and_miss_behavior(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cold scan populates scan_cache.json; warm scan reuses cached entries with zero re-audits."""
    repo, rig_dir, reg_path = _init_repo_with_traps(tmp_path)
    src = repo / "src"
    src.mkdir()
    clean_file = src / "clean.py"
    clean_file.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    bad_file = src / "bad.py"
    bad_file.write_text(
        "def risky() -> None:\n    try:\n        work()\n    except Exception:\n        pass\n",
        encoding="utf-8",
    )

    monkeypatch.chdir(repo)
    audited = _install_audit_spy(monkeypatch)

    rc1, out1, _ = _run_traps(["scan", "--json"], rig_dir)
    assert rc1 == 1
    rep1 = json.loads(out1)
    assert rep1["scanned_files"] == 2
    assert len(rep1["violations"]) == 1
    assert len(audited) == 2  # cold scan misses all 2 files

    cache_path = rig_dir / "scan_cache.json"
    assert cache_path.is_file()
    cache_payload = json.loads(cache_path.read_text(encoding="utf-8"))
    assert cache_payload["version"] == CACHE_SCHEMA_VERSION
    assert cache_payload["registry_sha256"] == compute_registry_sha([reg_path])
    assert cache_payload["config_sha256"] == compute_config_sha(rig_dir)
    assert cache_payload["packs_key"] == "cand=0"
    assert set(cache_payload["files"].keys()) == {"src/bad.py|0", "src/clean.py|0"}
    assert len(cache_payload["files"]["src/bad.py|0"]["violations"]) == 1
    assert cache_payload["files"]["src/clean.py|0"]["violations"] == []

    # Warm scan: zero files re-audited, cached violations still returned accurately
    audited.clear()
    rc2, out2, _ = _run_traps(["scan", "--json"], rig_dir)
    assert rc2 == 1
    rep2 = json.loads(out2)
    assert audited == []
    assert rep2["scanned_files"] == rep1["scanned_files"]
    assert rep2["violations"] == rep1["violations"]


def test_file_edit_creation_and_deletion_invalidation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Editing or adding a file invalidates only that file; deleting removes its cache entry."""
    repo, rig_dir, _ = _init_repo_with_traps(tmp_path)
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "b.py").write_text("y = 2\n", encoding="utf-8")

    monkeypatch.chdir(repo)
    audited = _install_audit_spy(monkeypatch)

    rc_cold, _, _ = _run_traps(["scan", "--json"], rig_dir)
    assert rc_cold == 0
    assert {p.name for p in audited} == {"a.py", "b.py"}

    # Edit only a.py (different size and content introducing a violation)
    audited.clear()
    (repo / "a.py").write_text(
        "def f():\n    try:\n        pass\n    except Exception:\n        pass\n",
        encoding="utf-8",
    )
    rc_edit, out_edit, _ = _run_traps(["scan", "--json"], rig_dir)
    assert rc_edit == 1
    assert [p.name for p in audited] == ["a.py"]
    assert json.loads(out_edit)["scanned_files"] == 2

    # Create a new file c.py -> only c.py audited
    audited.clear()
    (repo / "c.py").write_text("z = 3\n", encoding="utf-8")
    rc_add, out_add, _ = _run_traps(["scan", "--json"], rig_dir)
    assert rc_add == 1
    assert [p.name for p in audited] == ["c.py"]
    assert json.loads(out_add)["scanned_files"] == 3

    # Delete b.py -> zero re-audits, cache shrinks to 2 entries
    audited.clear()
    (repo / "b.py").unlink()
    rc_del, out_del, _ = _run_traps(["scan", "--json"], rig_dir)
    assert rc_del == 1
    assert audited == []
    assert json.loads(out_del)["scanned_files"] == 2
    cache_files = json.loads((rig_dir / "scan_cache.json").read_text(encoding="utf-8"))["files"]
    assert set(cache_files.keys()) == {"a.py|0", "c.py|0"}


def test_trap_registry_edit_invalidation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Modifying the trap registry or a YAML rule file changes registry SHA and invalidates cache."""
    repo, rig_dir, reg_path = _init_repo_with_traps(tmp_path)
    (repo / "app.py").write_text("res = custom_legacy_call()\n", encoding="utf-8")

    yaml_rule = rig_dir / "custom_traps.yaml"
    yaml_rule.write_text("id: TRAP-YAML-1\nstatus: promoted\n", encoding="utf-8")
    sha_before = compute_registry_sha([reg_path, yaml_rule])
    assert sha_before == compute_registry_sha([yaml_rule, reg_path])
    yaml_rule.write_text("id: TRAP-YAML-1\nstatus: dismissed\n", encoding="utf-8")
    assert compute_registry_sha([reg_path, yaml_rule]) != sha_before

    monkeypatch.chdir(repo)
    audited = _install_audit_spy(monkeypatch)

    rc1, out1, _ = _run_traps(["scan", "--json"], rig_dir)
    assert rc1 == 0
    assert len(audited) == 1
    assert json.loads(out1)["violations"] == []

    # Register a new promoted trap matching custom_legacy_call()
    audited.clear()
    register_trap(
        domain="python",
        title="No custom_legacy_call",
        pattern=r"\bcustom_legacy_call\(",
        forbidden="Calling deprecated custom_legacy_call()",
        source_trace="test:registry-invalidation",
        pos_fixture="custom_legacy_call()",
        neg_fixture="modern_call()",
        remediation="Replace custom_legacy_call() with modern_call() in all modules.",
        status="promoted",
        registry_path=reg_path,
    )

    rc2, out2, _ = _run_traps(["scan", "--json"], rig_dir)
    assert rc2 == 1
    assert len(audited) == 1
    rep2 = json.loads(out2)
    assert len(rep2["violations"]) == 1
    cache_payload = json.loads((rig_dir / "scan_cache.json").read_text(encoding="utf-8"))
    assert cache_payload["registry_sha256"] == compute_registry_sha([reg_path])


def test_rig_json_edit_invalidation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Editing rig.json changes config_sha256 and triggers a full cache-miss rescan."""
    repo, rig_dir, _ = _init_repo_with_traps(tmp_path)
    assert compute_config_sha(None) == ""
    assert compute_config_sha(tmp_path / "missing_rig") == ""

    (repo / "mod.py").write_text("x = 42\n", encoding="utf-8")
    monkeypatch.chdir(repo)
    audited = _install_audit_spy(monkeypatch)

    rc1, _, _ = _run_traps(["scan", "--json"], rig_dir)
    assert rc1 == 0
    assert len(audited) == 1
    old_sha = compute_config_sha(rig_dir)

    audited.clear()
    (rig_dir / "rig.json").write_text(
        json.dumps({"version": "1.0.0", "scan": {"exclude_dirs": ["scratch"]}}, indent=2),
        encoding="utf-8",
    )
    new_sha = compute_config_sha(rig_dir)
    assert new_sha != old_sha

    rc2, _, _ = _run_traps(["scan", "--json"], rig_dir)
    assert rc2 == 0
    assert len(audited) == 1
    cache_payload = json.loads((rig_dir / "scan_cache.json").read_text(encoding="utf-8"))
    assert cache_payload["config_sha256"] == new_sha


@pytest.mark.parametrize(
    "corrupt_content",
    [
        "{not valid json",
        '["list", "instead", "of", "dict"]',
        json.dumps({"version": 999, "registry_sha256": "x", "packs_key": "cand=0", "config_sha256": "y", "files": {}}),
        json.dumps({"version": 1, "registry_sha256": "x", "packs_key": "cand=0", "config_sha256": "y", "files": []}),
    ],
)
def test_corrupt_cache_fail_closed_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    corrupt_content: str,
) -> None:
    """Corrupt JSON, non-dict payload, or bad schema version falls back cleanly to full rescan."""
    repo, rig_dir, reg_path = _init_repo_with_traps(tmp_path)
    (repo / "main.py").write_text(
        "def run():\n    try:\n        work()\n    except Exception:\n        pass\n",
        encoding="utf-8",
    )
    cache_path = rig_dir / "scan_cache.json"
    cache_path.write_text(corrupt_content, encoding="utf-8")

    reg_sha = compute_registry_sha([reg_path])
    cfg_sha = compute_config_sha(rig_dir)
    assert load_scan_cache(cache_path, reg_sha, "cand=0", cfg_sha) == {}

    monkeypatch.chdir(repo)
    audited = _install_audit_spy(monkeypatch)
    rc, out, _ = _run_traps(["scan", "--json"], rig_dir)
    assert rc == 1
    assert len(audited) == 1
    rep = json.loads(out)
    assert len(rep["violations"]) == 1

    repaired = json.loads(cache_path.read_text(encoding="utf-8"))
    assert repaired["version"] == CACHE_SCHEMA_VERSION
    assert "main.py|0" in repaired["files"]


def _assert_cache_link_refusal(
    cache_path: Path,
    verify_path: Path,
    sentinel_text: str,
    cache_meta: dict[str, str],
) -> None:
    assert (
        load_scan_cache(
            cache_path,
            cache_meta["registry_sha"],
            cache_meta["packs_key"],
            cache_meta["config_sha"],
        )
        == {}
    )
    with pytest.raises(OSError):
        save_scan_cache(cache_path, cache_meta, {})
    assert verify_path.read_text(encoding="utf-8") == sentinel_text


def _setup_symlink_targets(
    tmp_path: Path,
    repo: Path,
    rig_dir: Path,
    sentinel_text: str,
) -> tuple[Path, Path]:
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_target = outside_dir / "secret_target.json"
    outside_target.write_text(sentinel_text, encoding="utf-8")

    outside_py = outside_dir / "linked.py"
    outside_py.write_text("except Exception:\n    pass\n", encoding="utf-8")

    cache_link = rig_dir / "scan_cache.json"
    target_link = repo / "linked.py"
    try:
        os.symlink(outside_target, cache_link)
        os.symlink(outside_py, target_link)
    except OSError:
        pytest.skip("OS lacks symlink creation privileges")
    return cache_link, outside_target


def test_symlink_cache_and_target_refusal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Refuse to read or overwrite symlinked scan_cache.json and skip symlinked scan targets."""
    repo, rig_dir, reg_path = _init_repo_with_traps(tmp_path)
    (repo / "real.py").write_text("x = 1\n", encoding="utf-8")

    reg_sha = compute_registry_sha([reg_path])
    cfg_sha = compute_config_sha(rig_dir)
    cache_meta = {"registry_sha": reg_sha, "packs_key": "cand=0", "config_sha": cfg_sha}
    cache_path = rig_dir / "scan_cache.json"
    sentinel_text = json.dumps({
        "version": CACHE_SCHEMA_VERSION,
        "registry_sha256": reg_sha,
        "packs_key": "cand=0",
        "config_sha256": cfg_sha,
        "files": {"real.py|0": {"mtime_ns": 1, "size": 1, "violations": [{"trap_id": "FAKE"}]}},
    })
    cache_path.write_text(sentinel_text, encoding="utf-8")

    # Deterministic link refusal check regardless of OS symlink privileges
    orig_is_link = traps_cache._is_link
    monkeypatch.setattr(traps_cache, "_is_link", lambda p: Path(p) == cache_path or orig_is_link(p))
    _assert_cache_link_refusal(cache_path, cache_path, sentinel_text, cache_meta)
    monkeypatch.undo()
    cache_path.unlink()

    cache_link, outside_target = _setup_symlink_targets(tmp_path, repo, rig_dir, sentinel_text)
    _assert_cache_link_refusal(cache_link, outside_target, sentinel_text, cache_meta)

    traps = load_promoted_traps(reg_path)
    walk_opts = traps_engine._build_walk_opts({"repo_root": repo})
    walked = fast_walk_targets([repo], repo, walk_opts)
    assert [rel for _, rel, _, _, _ in walked] == ["real.py"]

    scanned_n, viols = fast_scan_paths(
        [repo],
        traps,
        repo,
        _fast_scan_hooks(),
        walk_opts,
        cache_opts={"cache_path": cache_link, **cache_meta},
    )
    assert scanned_n == 1
    assert viols == []
    assert outside_target.read_text(encoding="utf-8") == sentinel_text


def test_full_and_write_baseline_bypass_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`--full` and `--write-baseline` bypass cached clean entries and audit every file."""
    repo, rig_dir, reg_path = _init_repo_with_traps(tmp_path)
    (repo / "one.py").write_text("a = 1\n", encoding="utf-8")
    (repo / "two.py").write_text("b = 2\n", encoding="utf-8")

    monkeypatch.chdir(repo)
    audited = _install_audit_spy(monkeypatch)

    # Warm the cache first
    rc_warm, _, _ = _run_traps(["scan", "--json"], rig_dir)
    assert rc_warm == 0
    assert len(audited) == 2

    # Confirm cache hits when flags absent
    audited.clear()
    rc_hit, _, _ = _run_traps(["scan", "--json"], rig_dir)
    assert rc_hit == 0
    assert audited == []

    # --full bypasses cache
    full_args = _parse_traps_args(["scan", "--full", "--json"])
    assert _build_scan_cache_opts(full_args, rig_dir, repo.resolve(), [reg_path]) is None
    audited.clear()
    rc_full, _, _ = _run_traps(["scan", "--full", "--json"], rig_dir)
    assert rc_full == 0
    assert {p.name for p in audited} == {"one.py", "two.py"}

    # --write-baseline bypasses cache
    baseline_path = rig_dir / "traps.baseline.json"
    wb_args = _parse_traps_args(["scan", "--write-baseline", str(baseline_path), "--json"])
    assert _build_scan_cache_opts(wb_args, rig_dir, repo.resolve(), [reg_path]) is None
    audited.clear()
    rc_wb, out_wb, _ = _run_traps(["scan", "--write-baseline", str(baseline_path), "--json"], rig_dir)
    assert rc_wb == 0
    assert json.loads(out_wb)["scanned_files"] == 2
    assert {p.name for p in audited} == {"one.py", "two.py"}
    assert baseline_path.is_file()


def _write_doc_fixtures(root: Path, rel_paths: tuple[str, ...] | List[str]) -> None:
    for rel in rel_paths:
        fp = root / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text("FORBIDDEN_DOC_TOKEN\n", encoding="utf-8")


def _assert_outside_doc_parity(
    outside: Path,
    repo: Path,
    trap: Dict[str, Any],
    walk_opts: Any,
) -> None:
    outside_targets = [outside / "AGENTS.md", outside / "CONTEXT.md", outside / "sub" / "CONTEXT.md"]
    std_outside = {p.name for p in outside_targets if audit_file(p, [trap], repo_root=repo)}
    _, fast_outside_viols = fast_scan_paths(outside_targets, [trap], repo, _fast_scan_hooks(), walk_opts)
    fast_outside = {Path(v["file"]).name for v in fast_outside_viols}
    assert std_outside == fast_outside == {"AGENTS.md"}


def test_agents_and_context_basename_matcher_parity(tmp_path: Path) -> None:
    """Fast walker/matcher matches standard traps_engine basename and depth rules identically."""
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    rel_candidates = [
        "AGENTS.md",
        "pkg/AGENTS.md",
        "deep/sub/AGENTS.md",
        "CONTEXT.md",
        "SubProject/CONTEXT.md",
        ".agents/orchestrator/CONTEXT.md",
        "a/b/CONTEXT.md",
        "README.md",
    ]
    _write_doc_fixtures(repo, rel_candidates)
    _write_doc_fixtures(outside, ("AGENTS.md", "CONTEXT.md", "sub/CONTEXT.md"))

    ctx_globs = ["AGENTS.md", "CONTEXT.md", "*/CONTEXT.md"]
    trap = {
        "id": "TRAP-DOC-01",
        "title": "Context doc guard",
        "reason": "Forbidden doc token",
        "remediation": "Remove FORBIDDEN_DOC_TOKEN from AGENTS.md and CONTEXT.md documents.",
        "trigger_pattern": r"FORBIDDEN_DOC_TOKEN",
        "target_globs": ctx_globs,
        "status": "promoted",
    }

    expected_anchored = {
        "AGENTS.md": True,
        "pkg/AGENTS.md": True,
        "deep/sub/AGENTS.md": True,
        "CONTEXT.md": True,
        "SubProject/CONTEXT.md": True,
        ".agents/orchestrator/CONTEXT.md": False,
        "a/b/CONTEXT.md": False,
        "README.md": False,
    }
    for rel, should_match in expected_anchored.items():
        assert is_target_applicable(repo / rel, ctx_globs, repo_root=repo) is should_match, rel

    walk_opts = traps_engine._build_walk_opts({"repo_root": repo})
    _, fast_viols = fast_scan_paths([repo], [trap], repo, _fast_scan_hooks(), walk_opts)
    fast_matched = {
        Path(v["file"]).resolve().relative_to(repo.resolve()).as_posix()
        for v in fast_viols
    }
    std_matched = {rel for rel in rel_candidates if audit_file(repo / rel, [trap], repo_root=repo)}
    assert fast_matched == std_matched == {k for k, v in expected_anchored.items() if v}

    # Unanchored outside files: AGENTS.md matches by basename; CONTEXT.md & */CONTEXT.md require anchored depth
    _assert_outside_doc_parity(outside, repo, trap, walk_opts)


def test_warm_scan_strictly_faster_than_cold_scan(tmp_path: Path) -> None:
    """Warm cached scan executes strictly faster than cold scan across 100 populated files."""
    repo, rig_dir, reg_path = _init_repo_with_traps(tmp_path, pack="all")
    src = repo / "src"
    body_lines = "\n".join(f"def helper_{k}(val: int) -> int:\n    return val + {k}" for k in range(30))
    for i in range(100):
        sub = src / f"pkg_{i // 10}"
        sub.mkdir(parents=True, exist_ok=True)
        extra = "\ntry:\n    pass\nexcept Exception:\n    pass\n" if i % 20 == 0 else ""
        (sub / f"mod_{i}.py").write_text(body_lines + extra + "\n", encoding="utf-8")

    traps = load_promoted_traps(reg_path)
    walk_opts = traps_engine._build_walk_opts({"repo_root": repo})
    cache_opts = {
        "cache_path": rig_dir / "scan_cache.json",
        "registry_sha": compute_registry_sha([reg_path]),
        "packs_key": "cand=0",
        "config_sha": compute_config_sha(rig_dir),
    }

    t0 = time.perf_counter()
    cold_count, cold_viols = fast_scan_paths(
        [repo], traps, repo, _fast_scan_hooks(), walk_opts, cache_opts=cache_opts
    )
    cold_elapsed = time.perf_counter() - t0

    t1 = time.perf_counter()
    warm_count, warm_viols = fast_scan_paths(
        [repo], traps, repo, _fast_scan_hooks(), walk_opts, cache_opts=cache_opts
    )
    warm_elapsed = time.perf_counter() - t1

    assert cold_count == 100
    assert warm_count == cold_count
    assert warm_viols == cold_viols
    assert len(cold_viols) == 5
    assert warm_elapsed < cold_elapsed, (
        f"Expected warm scan ({warm_elapsed:.4f}s) < cold scan ({cold_elapsed:.4f}s)"
    )


def test_v030_s4_01_rust_cfg_masking_unclosed_linear_time() -> None:
    """V030-S4-01: unclosed #[cfg( * 5000 finishes in linear time < 100 ms."""
    for payload in ("#[cfg(" * 5000, ("#[cfg(" * 5000) + "]"):
        t0 = time.perf_counter()
        out = _mask_rust_cfg_test_blocks(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert out == payload
        assert elapsed_ms < 100.0, f"Expected < 100 ms, got {elapsed_ms:.2f} ms"


def test_v030_s4_02_untrusted_repo_traps_warns_and_explicit_registry_still_works(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """V030-S4-02: STIGMERIG_TRUST_REPO_TRAPS=0 skips repo traps with warning while --registry still loads."""
    repo, rig_dir, reg_path = _init_repo_with_traps(tmp_path)
    (repo / "stigmerig.traps.json").write_text(
        json.dumps({"version": "1.0.0", "traps": [{"id": "TRAP-REPO-1", "trigger_pattern": r"\beval\(", "status": "promoted"}]}),
        encoding="utf-8",
    )
    (repo / ".github").mkdir()
    (repo / ".github" / "traps.json").write_text(
        json.dumps({"version": "1.0.0", "traps": [{"id": "TRAP-REPO-2", "trigger_pattern": r"\bexec\(", "status": "promoted"}]}),
        encoding="utf-8",
    )
    (repo / "app.py").write_text("eval('1')\n", encoding="utf-8")

    monkeypatch.setenv("STIGMERIG_TRUST_REPO_TRAPS", "0")
    err_buf = io.StringIO()
    with redirect_stderr(err_buf):
        regs = discover_repo_trap_registries(repo, rig_dir)
    warn_text = err_buf.getvalue()
    assert regs == [reg_path.resolve()]
    assert "STIGMERIG_TRUST_REPO_TRAPS=1" in warn_text
    assert "traps.registry_path" in warn_text

    explicit_reg = tmp_path / "explicit.traps.json"
    explicit_reg.write_text(
        json.dumps({
            "version": "1.0.0",
            "traps": [{
                "trap_id": "TRAP-EXP-1",
                "title": "Explicit eval",
                "trigger_pattern": r"\beval\(",
                "status": "promoted",
                "target_globs": ["**/*.py"],
            }],
        }),
        encoding="utf-8",
    )
    monkeypatch.chdir(repo)
    rc, out, _ = _run_traps(["scan", "--registry", str(explicit_reg), "--json"], rig_dir)
    assert rc == 1
    assert [v["trap_id"] for v in json.loads(out)["violations"]] == ["TRAP-EXP-1"]


def test_v030_s4_02_branch_overlap_redos_rejects_ambiguous_keeps_bundled() -> None:
    """V030-S4-02: reject non-bundled overlapping repeated BRANCH patterns while bundled TRAP-RS-003/004 pass."""
    for bad_pat in (r"(a|a)+b", r"([a-z]x|[e-z]y)+b"):
        assert _has_nested_quantifier_redos(bad_pat) is True
        assert _safe_compile_trap_regex(bad_pat, "line") is None
        ok, _ = validate_trap_payload(bad_pat, "ax", "z")
        assert ok is False

    rs_by_id = {t["trap_id"]: t for t in traps_packs.STARTER_TRAP_PACKS["rust"]}
    for trap_id in ("TRAP-RS-003", "TRAP-RS-004"):
        pat = rs_by_id[trap_id]["trigger_pattern"]
        assert _has_nested_quantifier_redos(pat) is False
        assert _safe_compile_trap_regex(pat, "line") is not None


def test_v030_s4_03_freshness_unclosed_quote_linear_time() -> None:
    """V030-S4-03: unclosed quote sequence \"'\\ * 5000 finishes < 100 ms."""
    evil_line = "\"'\\" * 5000
    t0 = time.perf_counter()
    segs, in_block, in_triple, has_code = traps_freshness._scan_line_comments(
        evil_line,
        in_block=False,
        in_triple=None,
        is_python=True,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert segs == []
    assert in_block is False
    assert in_triple is None
    assert has_code is True
    assert elapsed_ms < 100.0, f"Expected < 100 ms, got {elapsed_ms:.2f} ms"


def _make_receipt(hunters: Any, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {"schema_version": 1, "hunters": hunters, "findings": findings}


def _valid_finding(**overrides: Any) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "id": "F-1",
        "path": "src/app.py",
        "line": 10,
        "check_class": "command_sink",
        "severity": "HIGH",
        "verifier_model": "claude-sonnet-4",
        "verifier_conversation_id": "conv-1",
        "verdict": "DISPROVED",
    }
    base.update(overrides)
    return base


def test_v030_s4_04_09_verify_appsec_receipt_security_guards(tmp_path: Path) -> None:
    """V030-S4-04/09: verify_appsec_receipt rejects empty hunters, same-family models, bad check_class, oversize, bad UTF-8, and deep JSON."""
    p_empty_hunter = tmp_path / "empty_hunter.json"
    p_empty_hunter.write_text(json.dumps(_make_receipt([{}], [])), encoding="utf-8")
    assert verify_appsec_receipt(p_empty_hunter)["ok"] is False

    p_same_fam = tmp_path / "same_family.json"
    p_same_fam.write_text(
        json.dumps(_make_receipt(["Qwen3.8"], [_valid_finding(verifier_model="qwen-2.5")])),
        encoding="utf-8",
    )
    res_fam = verify_appsec_receipt(p_same_fam)
    assert res_fam["ok"] is False
    assert any("cross-model separation" in e for e in res_fam["errors"])

    p_same_unknown = tmp_path / "same_unknown.json"
    p_same_unknown.write_text(
        json.dumps(_make_receipt(["Acme-Custom-9"], [_valid_finding(verifier_model="  acme-custom-9  ")])),
        encoding="utf-8",
    )
    assert verify_appsec_receipt(p_same_unknown)["ok"] is False

    p_bad_cls = tmp_path / "bad_class.json"
    p_bad_cls.write_text(
        json.dumps(_make_receipt(["gpt-5"], [_valid_finding(check_class="magic_sink")])),
        encoding="utf-8",
    )
    assert verify_appsec_receipt(p_bad_cls)["ok"] is False

    p_big = tmp_path / "oversize.json"
    p_big.write_bytes(b" " * (MAX_FILE_SIZE + 1))
    res_big = verify_appsec_receipt(p_big)
    assert res_big["ok"] is False
    assert any("maximum size" in e for e in res_big["errors"])

    p_bad_utf8 = tmp_path / "bad_utf8.json"
    p_bad_utf8.write_bytes(b"\xff\xfe\xfd")
    assert verify_appsec_receipt(p_bad_utf8)["ok"] is False

    p_deep = tmp_path / "deep_nest.json"
    p_deep.write_text(("[" * 50000) + ("]" * 50000), encoding="utf-8")
    res_deep = verify_appsec_receipt(p_deep)
    assert res_deep["ok"] is False
    assert any("Invalid JSON" in e for e in res_deep["errors"])


class _FakeDirEntry:
    def __init__(self, path: Path, is_dir: bool) -> None:
        self.name = path.name
        self.path = str(path)
        self._is_dir = is_dir

    def is_symlink(self) -> bool:
        return False

    def is_dir(self, follow_symlinks: bool = False) -> bool:
        return self._is_dir


def _install_deep_tree_scandir(monkeypatch: pytest.MonkeyPatch, root: Path, max_depth: int) -> None:
    """Stub scandir/lstat/is_link so depth-66 traversal runs hermetically without OS MAX_PATH limits."""
    depth_by_dir: Dict[str, int] = {str(root): 0}
    cur = root
    for d in range(1, max_depth + 1):
        cur = cur / f"d{d}"
        depth_by_dir[str(cur)] = d

    class _FakeScandirCtx:
        def __init__(self, entries: List[_FakeDirEntry]) -> None:
            self._entries = entries

        def __enter__(self) -> List[_FakeDirEntry]:
            return self._entries

        def __exit__(self, *args: Any) -> None:
            return None

    def _fake_scandir(path: str) -> _FakeScandirCtx:
        depth = depth_by_dir.get(path)
        if depth is None:
            return _FakeScandirCtx([])
        entries: List[_FakeDirEntry] = []
        if depth < max_depth:
            entries.append(_FakeDirEntry(Path(path) / f"d{depth + 1}", is_dir=True))
        if depth >= 64:
            entries.append(_FakeDirEntry(Path(path) / f"f{depth}.py", is_dir=False))
        return _FakeScandirCtx(entries)

    fake_stat = os.stat_result((0o100644, 0, 0, 1, 0, 0, 10, 1, 1, 1))
    monkeypatch.setattr(traps_cache.os, "scandir", _fake_scandir)
    monkeypatch.setattr(traps_cache.os, "lstat", lambda _p: fake_stat)
    monkeypatch.setattr(traps_cache, "_is_link", lambda _p: False)


def test_v030_s4_05_08_caps_glob_depth_and_cache_entry_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """V030-S4-05..08: 500-violation cap, compile_glob_regex ** collapse & 512 cap, depth cap 64, and bool/non-dict cache rejection."""
    trap = {
        "trap_id": "TRAP-CAP-1",
        "title": "Match every line",
        "trigger_pattern": r"BAD_CALL",
        "status": "promoted",
        "target_globs": ["**/*.py"],
    }
    many_lines = "\n".join(["BAD_CALL()"] * 600)
    target_py = tmp_path / "many.py"
    target_py.write_text(many_lines, encoding="utf-8")

    std_hits = audit_content_for_traps(many_lines, [trap], file_path=str(target_py), repo_root=tmp_path)
    assert len(std_hits) == MAX_VIOLATIONS_PER_FILE == 500
    hooks = _fast_scan_hooks()
    prep_hits = audit_file_prepared(target_py, ("many.py", False), prepare_traps([trap], hooks), hooks, content=many_lines)
    assert len(prep_hits) == 500

    collapsed = compile_glob_regex("**/**/**/**/**/src/**/mod.py")
    assert collapsed.match("a/b/src/c/mod.py") is not None
    overlong = compile_glob_regex("a/" * 260)
    assert overlong == re.compile(r"(?!)")

    assert _MAX_WALK_DEPTH == 64
    walk_root = tmp_path / "walk_root"
    walk_root.mkdir()
    walk_opts = traps_engine._build_walk_opts({"repo_root": walk_root})
    ctx = traps_cache._build_walk_ctx(walk_root.resolve(), [walk_root.resolve()], walk_opts)
    _install_deep_tree_scandir(monkeypatch, walk_root, max_depth=66)
    collected: List[Any] = []
    _walk_dir_scandir(str(walk_root), ctx, collected)
    collected_names = {item[0].name for item in collected}
    assert collected_names == {"f64.py"}

    assert _cache_entry_valid({"mtime_ns": True, "size": 10, "violations": []}, 1, 10) is False
    assert _cache_entry_valid({"mtime_ns": 10, "size": False, "violations": []}, 10, 0) is False
    assert _cache_entry_valid({"mtime_ns": 10, "size": 5, "violations": ["not-a-dict"]}, 10, 5) is False
    assert _cache_entry_valid(
        {"mtime_ns": 10, "size": 5, "violations": [{"trap_id": "T", "file": "a.py", "line": True}]},
        10,
        5,
    ) is False
    assert _cache_entry_valid(
        {"mtime_ns": 10, "size": 5, "violations": [{"trap_id": "T", "file": "a.py", "line": 3}]},
        10,
        5,
    ) is True
