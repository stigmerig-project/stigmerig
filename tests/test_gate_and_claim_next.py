"""Hermetic unit tests for stigmerig gate, H1-03, task claim --next, compact outputs, and L1 guide."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, db_helpers, gate, traps_cache, traps_engine  # noqa: E402
from stigmerig.db import StigmeRigDB, estimate_text_tokens  # noqa: E402
from stigmerig.db_helpers import select_next_claimable_task  # noqa: E402
from stigmerig.gate import _collect_mode_paths, _scan_locked_diff, run_gate  # noqa: E402
from stigmerig.telemetry import TelemetryExporter  # noqa: E402
from stigmerig.traps_cache import fast_walk_targets  # noqa: E402

_GIT_STRIP = frozenset({
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
})


def _git_cmd(repo: Path, *args: str) -> str:
    """Execute git inside repo with stripped repo override env vars."""
    env = {k: v for k, v in os.environ.items() if k not in _GIT_STRIP}
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout


def _call_cli(argv: List[str], cwd: Path) -> Tuple[int, str, str]:
    """Run stigmerig.cli.main in-process inside cwd capturing stdout and stderr."""
    out_buf, err_buf = io.StringIO(), io.StringIO()
    prev_cwd = Path.cwd()
    os.chdir(cwd)
    try:
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = cli.main(argv)
    finally:
        os.chdir(prev_cwd)
    return rc, out_buf.getvalue(), err_buf.getvalue()


_GATE_GIT_TEMPLATE: Optional[Path] = None


@pytest.fixture(scope="module", autouse=True)
def _build_gate_git_template(tmp_path_factory: pytest.TempPathFactory) -> None:
    """Build one clean baseline git repo per module for _make_git_rig cloning."""
    global _GATE_GIT_TEMPLATE
    tmpl = tmp_path_factory.mktemp("gate_git_tmpl") / "repo"
    (tmpl / "tests").mkdir(parents=True, exist_ok=True)
    (tmpl / ".stigmerig").mkdir(parents=True, exist_ok=True)
    (tmpl / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    (tmpl / "app.py").write_text("def add(x: int, y: int) -> int:\n    return x + y\n", encoding="utf-8")
    (tmpl / "tests" / "test_sample.py").write_text("def test_ok() -> None:\n    assert 1 == 1\n    assert 2 == 2\n", encoding="utf-8")
    _git_cmd(tmpl, "init")
    _git_cmd(tmpl, "config", "user.name", "Tester")
    _git_cmd(tmpl, "config", "user.email", "tester@example.com")
    _git_cmd(tmpl, "add", "AGENTS.md", "app.py", "tests/test_sample.py")
    _git_cmd(tmpl, "commit", "-m", "init")
    _GATE_GIT_TEMPLATE = tmpl


def _make_git_rig(
    base: Path,
    *,
    rig_cfg: Optional[Dict[str, Any]] = None,
    traps: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[Path, Path]:
    """Clone the module git repo template with .stigmerig config."""
    repo = base / "repo"
    rig_dir = repo / ".stigmerig"
    if _GATE_GIT_TEMPLATE is not None:
        shutil.copytree(_GATE_GIT_TEMPLATE, repo, symlinks=True)
    else:
        (repo / "tests").mkdir(parents=True, exist_ok=True)
        rig_dir.mkdir(parents=True, exist_ok=True)
        (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
        (repo / "app.py").write_text("def add(x: int, y: int) -> int:\n    return x + y\n", encoding="utf-8")
        (repo / "tests" / "test_sample.py").write_text("def test_ok() -> None:\n    assert 1 == 1\n    assert 2 == 2\n", encoding="utf-8")
        _git_cmd(repo, "init")
        _git_cmd(repo, "config", "user.name", "Tester")
        _git_cmd(repo, "config", "user.email", "tester@example.com")
        _git_cmd(repo, "add", "AGENTS.md", "app.py", "tests/test_sample.py")
        _git_cmd(repo, "commit", "-m", "init")
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "rig.json").write_text(json.dumps(rig_cfg or {"version": "0.2.3"}, indent=2), encoding="utf-8")
    if traps is not None:
        (rig_dir / "traps.json").write_text(json.dumps({"version": "1.0.0", "traps": traps}, indent=2), encoding="utf-8")
    return repo, rig_dir


def test_gate_clean_repo_truth_table_and_latency(tmp_path: Path) -> None:
    """Clean repo gate returns truth table schema and completes well under 350ms."""
    repo, rig_dir = _make_git_rig(tmp_path)
    expected_gates = {"secrets", "traps", "health_diff", "test_lock", "high_friction"}
    expected_keys = {"ok", "mode", "scanned_files", "gates", "high_friction_matches", "violations", "next_action"}

    for mode in ("changed", "staged", "full"):
        rc, out, _ = _call_cli(["--rig-dir", str(rig_dir), "gate", f"--{mode}", "--json"], repo)
        assert rc == 0
        payload = json.loads(out)
        assert set(payload.keys()) == expected_keys
        assert payload["ok"] is True
        assert payload["mode"] == mode
        assert set(payload["gates"].keys()) == expected_gates
        assert all(payload["gates"].values())
        assert payload["violations"] == []

    t0_inproc = time.perf_counter()
    res_inproc = run_gate(rig_dir, mode="changed")
    assert res_inproc["ok"] is True
    assert (time.perf_counter() - t0_inproc) < 0.25

    _call_cli(["--rig-dir", str(rig_dir), "gate", "--changed", "--json"], repo)
    t0_cli = time.perf_counter()
    rc_cli, out_cli, _ = _call_cli(["--rig-dir", str(rig_dir), "gate", "--changed", "--json"], repo)
    elapsed_cli = time.perf_counter() - t0_cli
    assert rc_cli == 0
    assert json.loads(out_cli)["ok"] is True
    assert elapsed_cli < 0.35

    env = {k: v for k, v in os.environ.items() if k not in _GIT_STRIP}
    env["PYTHONPATH"] = str(SRC_DIR)
    cmd = [sys.executable, "-m", "stigmerig", "--rig-dir", str(rig_dir), "gate", "--changed", "--json"]
    proc = subprocess.run(cmd, cwd=str(repo), env=env, capture_output=True, text=True, check=False)
    assert proc.returncode == 0
    assert json.loads(proc.stdout)["ok"] is True


def test_gate_catches_injected_secret_and_promoted_trap(tmp_path: Path) -> None:
    """Gate fails on injected secret patterns and promoted traps across modes."""
    trap_def = {
        "trap_id": "TRAP-009",
        "title": "No dynamic eval",
        "trigger_pattern": r"\beval\(",
        "status": "promoted",
        "target_globs": ["**/*.py"],
    }
    repo, rig_dir = _make_git_rig(tmp_path, traps=[trap_def])

    secret_val = "test_secret_token_" + "0123456789abcdef"
    (repo / "app.py").write_text(f'SESSION_SECRET = "{secret_val}"\n', encoding="utf-8")
    rc_sec, out_sec, _ = _call_cli(["--rig-dir", str(rig_dir), "gate", "--changed", "--json"], repo)
    assert rc_sec == 1
    rep_sec = json.loads(out_sec)
    assert rep_sec["ok"] is False
    assert rep_sec["gates"]["secrets"] is False
    assert any(v["gate"] == "secrets" and v["path"] == "app.py" for v in rep_sec["violations"])

    (repo / "app.py").write_text('def calc(expr: str) -> object:\n    return eval(expr)\n', encoding="utf-8")
    _git_cmd(repo, "add", "app.py")
    rc_trap, out_trap, _ = _call_cli(["--rig-dir", str(rig_dir), "gate", "--staged", "--json"], repo)
    assert rc_trap == 1
    rep_trap = json.loads(out_trap)
    assert rep_trap["ok"] is False
    assert rep_trap["gates"]["traps"] is False
    assert any(v["gate"] == "traps" and "TRAP-009" in v["message"] for v in rep_trap["violations"])

    rc_full, out_full, _ = _call_cli(["--rig-dir", str(rig_dir), "gate", "--full", "--json"], repo)
    assert rc_full == 1
    assert json.loads(out_full)["gates"]["traps"] is False


def test_gate_test_lock_assertion_deletion_and_non_tester_task(tmp_path: Path) -> None:
    """test_lock blocks assertion deletions and non-unit_tester edits to tracked tests."""
    cfg = {"version": "0.2.3", "enforce_test_lock": True, "test_lock_mode": "existing_only"}
    repo, rig_dir = _make_git_rig(tmp_path, rig_cfg=cfg)
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    db.create_task(task_id="TSK-10", title="Write tests", archetype="unit_tester")
    db.create_task(task_id="TSK-11", title="Code change", archetype="implementer")

    test_file = repo / "tests" / "test_sample.py"
    test_file.write_text("def test_ok() -> None:\n    assert 1 == 1\n", encoding="utf-8")
    rc_del, out_del, _ = _call_cli(["--rig-dir", str(rig_dir), "gate", "--changed", "--task", "TSK-10", "--json"], repo)
    assert rc_del == 1
    rep_del = json.loads(out_del)
    assert rep_del["ok"] is False
    assert rep_del["gates"]["test_lock"] is False
    assert any(v["gate"] == "test_lock" for v in rep_del["violations"])

    test_file.write_text("def test_ok() -> None:\n    assert 1 == 1\n    assert 2 == 2\n# ok\n", encoding="utf-8")
    rc_ok, out_ok, _ = _call_cli(["--rig-dir", str(rig_dir), "gate", "--changed", "--task", "TSK-10", "--json"], repo)
    assert rc_ok == 0
    assert json.loads(out_ok)["gates"]["test_lock"] is True

    rc_imp, out_imp, _ = _call_cli(["--rig-dir", str(rig_dir), "gate", "--changed", "--task", "TSK-11", "--json"], repo)
    assert rc_imp == 1
    rep_imp = json.loads(out_imp)
    assert rep_imp["ok"] is False
    assert rep_imp["gates"]["test_lock"] is False


def test_gate_high_friction_matches_keeps_ok_true(tmp_path: Path) -> None:
    """High-friction glob matches flag high_friction=False while ok stays True."""
    cfg = {"version": "0.2.3", "high_friction_globs": ["AGENTS.md"]}
    repo, rig_dir = _make_git_rig(tmp_path, rig_cfg=cfg)
    (repo / "AGENTS.md").write_text("# Agents\nUpdated guidance.\n", encoding="utf-8")

    rc, out, _ = _call_cli(["--rig-dir", str(rig_dir), "gate", "--changed", "--json"], repo)
    assert rc == 0
    rep = json.loads(out)
    assert rep["ok"] is True
    assert rep["gates"]["secrets"] is True
    assert rep["gates"]["traps"] is True
    assert rep["gates"]["health_diff"] is True
    assert rep["gates"]["test_lock"] is True
    assert rep["gates"]["high_friction"] is False
    assert rep["high_friction_matches"] == ["glob:AGENTS.md"]
    assert "--evidence" in rep["next_action"]


def test_h1_03_collect_single_file_excludes_resolved_prefix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H1-03: fast_walk_targets excludes explicit files whose resolved path matches exclude_rel_prefixes."""
    repo = tmp_path / "repo"
    excluded = repo / "vendor_gen"
    kept_dir = repo / "src"
    excluded.mkdir(parents=True)
    kept_dir.mkdir(parents=True)
    real_excluded = excluded / "gen.py"
    real_kept = kept_dir / "main.py"
    real_excluded.write_text("X = 1\n", encoding="utf-8")
    real_kept.write_text("Y = 2\n", encoding="utf-8")

    link_parent = repo / "alias_dir"
    target_via_alias = link_parent / "gen.py"
    try:
        os.symlink(excluded, link_parent, target_is_directory=True)
    except (OSError, NotImplementedError):
        link_parent.mkdir()
        target_via_alias.write_text("X = 1\n", encoding="utf-8")
        orig_compute_rel = traps_cache._compute_rel

        def _mapped_rel(abs_path: Path, anchor: Optional[Path]) -> Tuple[str, bool]:
            if abs_path.resolve() == target_via_alias.resolve():
                return "vendor_gen/gen.py", False
            return orig_compute_rel(abs_path, anchor)

        monkeypatch.setattr(traps_cache, "_compute_rel", _mapped_rel)

    walk_opts = traps_engine._build_walk_opts({"extra_pruned_rel_prefixes": ("vendor_gen",)})
    items = fast_walk_targets([target_via_alias, real_kept], repo, walk_opts)
    rels = [row[1] for row in items]
    assert rels == ["src/main.py"]


def test_task_claim_next_priority_deps_epics_and_backpressure(tmp_path: Path) -> None:
    """task claim --next honors priority, dep:<ID>, epic exclusion, and backpressure."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (rig_dir / "rig.json").write_text(json.dumps({"version": "0.2.3", "max_pending_review": 1}), encoding="utf-8")
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    db.create_task(task_id="EPIC-1", title="Parent Epic", priority=1, tags="epic")
    db.create_task(task_id="TSK-LOW", title="Low Prio", parent_id="EPIC-1", priority=50)
    db.create_task(task_id="TSK-HIGH", title="High Prio", parent_id="EPIC-1", priority=10)
    db.create_task(task_id="TSK-DEP", title="Blocked", parent_id="EPIC-1", priority=1, tags="dep:TSK-HIGH")

    picked, reason = select_next_claimable_task(db.list_tasks(active_only=False))
    assert reason == "ok" and picked is not None and picked["id"] == "TSK-HIGH"

    rc1, out1, _ = _call_cli(["--rig-dir", str(rig_dir), "task", "claim", "--next", "--agent", "w1", "--json"], tmp_path)
    assert rc1 == 0 and json.loads(out1)["task_id"] == "TSK-HIGH"

    rc2, out2, _ = _call_cli(["--rig-dir", str(rig_dir), "task", "claim", "--next", "--agent", "w2", "--json"], tmp_path)
    assert rc2 == 0 and json.loads(out2)["task_id"] == "TSK-LOW"

    db.complete_task(task_id="TSK-HIGH", agent="w1", verifier="rev1")
    rc3, out3, _ = _call_cli(["--rig-dir", str(rig_dir), "task", "claim", "--next", "--agent", "w2", "--json"], tmp_path)
    assert rc3 == 0 and json.loads(out3)["task_id"] == "TSK-DEP"

    db.submit_for_review(task_id="TSK-LOW", agent="w2", summary="done")
    db.create_task(task_id="TSK-WAIT", title="Queued")
    rc_bp, out_bp, _ = _call_cli(["--rig-dir", str(rig_dir), "task", "claim", "--next", "--agent", "w3", "--json"], tmp_path)
    assert rc_bp == 0
    assert json.loads(out_bp)["claimed"] is False
    assert json.loads(out_bp)["task_id"] is None

    rc_force, out_force, _ = _call_cli(
        ["--rig-dir", str(rig_dir), "task", "claim", "--next", "--agent", "w3", "--force-backpressure", "--json"],
        tmp_path,
    )
    assert rc_force == 0 and json.loads(out_force)["task_id"] == "TSK-WAIT"

    rc_empty, out_empty, _ = _call_cli(["--rig-dir", str(rig_dir), "task", "claim", "--next", "--agent", "w3", "--json"], tmp_path)
    assert rc_empty == 0
    empty_payload = json.loads(out_empty)
    assert empty_payload["ok"] is True and empty_payload["claimed"] is False and empty_payload["task_id"] is None


def test_task_list_compact_vs_raw_and_json(tmp_path: Path) -> None:
    """On 60 tasks, default task list stays <= 40 lines valid JSON while --raw/--json emit 60."""
    rig_dir = tmp_path / ".stigmerig"
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    for idx in range(60):
        db.create_task(task_id=f"TSK-{idx:03d}", title=f"Task {idx}")

    rc_def, out_def, _ = _call_cli(["--rig-dir", str(rig_dir), "task", "list"], tmp_path)
    assert rc_def == 0
    assert len(out_def.splitlines()) <= 40
    assert len(json.loads(out_def)) == 35

    for flag in ("--raw", "--json"):
        rc_full, out_full, _ = _call_cli(["--rig-dir", str(rig_dir), "task", "list", flag], tmp_path)
        assert rc_full == 0
        assert len(json.loads(out_full)) == 60


def test_telemetry_metrics_ratios_and_compact_vs_raw(tmp_path: Path) -> None:
    """telemetry metrics shrinks default output >80%, keeps pending_review_tasks, and computes ratios."""
    rig_dir = tmp_path / ".stigmerig"
    db = StigmeRigDB(rig_dir=rig_dir)
    db.init_rig(scaffold_icm=False)
    empty_gov = TelemetryExporter(db).compute_topology_and_dmv_metrics()
    assert empty_gov["ceremony_to_velocity_ratio"] == 0.0
    assert empty_gov["tokens_per_merged_task"] == 0.0

    for idx in range(50):
        tid = f"TSK-{idx:03d}"
        db.create_task(task_id=tid, title=f"Task {idx}")
        db.claim_task(task_id=tid, agent="impl-1")
        db.submit_for_review(
            task_id=tid,
            agent="impl-1",
            summary="ready",
            diff_metrics={"lines_added": 10, "lines_deleted": 2, "files_deleted": 0},
        )
        db.approve_review(task_id=tid, verifier="rev-1")

    gov = TelemetryExporter(db).compute_topology_and_dmv_metrics()
    assert gov["ceremony_to_velocity_ratio"] > 0.0
    assert gov["tokens_per_merged_task"] > 0.0

    rc_def, out_def, _ = _call_cli(["--rig-dir", str(rig_dir), "telemetry", "metrics"], tmp_path)
    rc_raw, out_raw, _ = _call_cli(["--rig-dir", str(rig_dir), "telemetry", "metrics", "--raw"], tmp_path)
    assert rc_def == 0 and rc_raw == 0
    assert "Pending Review Tasks (`pending_review_tasks`)" in out_def
    assert len(out_def.encode("utf-8")) < len(out_raw.encode("utf-8")) * 0.20

    for extra in (["--json"], ["--raw", "--json"]):
        rc_j, out_j, _ = _call_cli(["--rig-dir", str(rig_dir), "telemetry", "metrics", *extra], tmp_path)
        assert rc_j == 0
        payload_j = json.loads(out_j)
        assert "durations" not in payload_j
        assert payload_j["durations_summary"]["count"] == 50
    rc_inc, out_inc, _ = _call_cli(["--rig-dir", str(rig_dir), "telemetry", "metrics", "--json", "--include-durations"], tmp_path)
    assert rc_inc == 0 and len(json.loads(out_inc)["durations"]) == 50


def test_guide_l1_golden_path_and_gate_topic(tmp_path: Path) -> None:
    """guide --tier L1 emits 4-verb Golden Path < 250 tokens and --topic gate --json returns L2 spec."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (rig_dir / "rig.json").write_text(json.dumps({"version": "0.2.3"}), encoding="utf-8")

    rc_l1, out_l1, _ = _call_cli(["--rig-dir", str(rig_dir), "guide", "--tier", "L1"], tmp_path)
    assert rc_l1 == 0
    for verb in ("task claim --next", "gate --changed", "task review", "refocus"):
        assert verb in out_l1
    assert estimate_text_tokens(out_l1)["estimated_tokens_composite"] < 250

    rc_gate, out_gate, _ = _call_cli(["--rig-dir", str(rig_dir), "guide", "--topic", "gate", "--json"], tmp_path)
    assert rc_gate == 0
    spec_payload = json.loads(out_gate)
    assert spec_payload["ok"] is True
    assert spec_payload["tier"] == "L2"
    assert spec_payload["topic"] == "gate"
    assert "stigmerig gate --changed --json" in spec_payload["spec"]["commands"]


def test_v030_s3_01_gate_fails_closed_on_git_error_and_timeout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """V030-S3-01: _collect_mode_paths/run_gate fail closed on git error/timeout; success keeps exact 5 gates."""
    repo, rig_dir = _make_git_rig(tmp_path)

    clean_res = run_gate(rig_dir, mode="changed")
    assert clean_res["ok"] is True
    assert set(clean_res["gates"].keys()) == {"secrets", "traps", "health_diff", "test_lock", "high_friction"}
    assert "git_enum" not in clean_res["gates"]

    def _fail_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args[0], 128, stdout="", stderr="fatal: git error")

    monkeypatch.setattr(gate.subprocess, "run", _fail_run)
    for mode in ("changed", "staged"):
        assert _collect_mode_paths(repo, mode) is None
    for mode in ("changed", "staged", "full"):
        res = run_gate(rig_dir, mode=mode)
        assert res["ok"] is False
        assert res["gates"]["git_enum"] is False
        assert any(v["gate"] == "git_enum" for v in res["violations"])

    def _timeout_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(args[0], 5)

    monkeypatch.setattr(gate.subprocess, "run", _timeout_run)
    for mode in ("changed", "staged"):
        assert _collect_mode_paths(repo, mode) is None
        res = run_gate(rig_dir, mode=mode)
        assert res["ok"] is False
        assert res["gates"]["git_enum"] is False


def test_v030_s3_02_no_ext_diff_and_git_env_strip_in_gate_and_db_helpers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """V030-S3-02: git diff uses --no-ext-diff (never git status) and _GIT_ENV_STRIP strips dangerous git env vars."""
    expected_stripped = {
        "GIT_EXTERNAL_DIFF",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
    }
    assert expected_stripped <= gate._GIT_ENV_STRIP
    assert expected_stripped <= db_helpers._GIT_ENV_STRIP

    repo, _ = _make_git_rig(tmp_path)
    recorded: List[tuple[List[str], Dict[str, str]]] = []

    def _spy_run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append((list(cmd), dict(kwargs.get("env") or {})))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    for var in expected_stripped:
        monkeypatch.setenv(var, f"injected-{var}")
    monkeypatch.setattr(gate.subprocess, "run", _spy_run)
    monkeypatch.setattr(db_helpers.subprocess, "run", _spy_run)

    _scan_locked_diff(repo, "changed", ["tests/test_sample.py"])
    _scan_locked_diff(repo, "staged", ["tests/test_sample.py"])
    _collect_mode_paths(repo, "staged")
    _collect_mode_paths(repo, "changed")
    db_helpers._git_head_exists_or_error(repo)

    assert len(recorded) == 5
    for cmd, env in recorded:
        assert expected_stripped.isdisjoint(env.keys())
        if "diff" in cmd:
            assert "--no-ext-diff" in cmd
        if "status" in cmd:
            assert "--no-ext-diff" not in cmd


def test_nested_sub_rig_gate_enumerates_scoped_changes(tmp_path: Path) -> None:
    """Nested sub-rig inside a parent git repo scans only its own subtree changes."""
    repo, _ = _make_git_rig(tmp_path)
    sub = repo / "subproject"
    sub_rig = sub / ".stigmerig"
    sub_rig.mkdir(parents=True, exist_ok=True)
    (sub_rig / "rig.json").write_text(json.dumps({"version": "0.3.2"}, indent=2), encoding="utf-8")
    (repo / "outside.py").write_text("x = 1\n", encoding="utf-8")
    (sub / "inside.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")

    res = run_gate(sub_rig, mode="changed")
    assert res["ok"] is True
    assert res["scanned_files"] == 1
