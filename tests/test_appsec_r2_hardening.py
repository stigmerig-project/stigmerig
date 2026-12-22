"""Red-first tests for Cycle 1 Round 2 AppSec HIGH hardening findings."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import _GIT_ENV_STRIP  # noqa: E402
from stigmerig.nist_report import (  # noqa: E402
    _build_witness_cache_key,
    _collect_policy_digest,
    _parse_tag_anchor_body,
    _run_witness_git,
    _verify_witness_policy_digest,
    anchor_witness_to_git_tag,
    build_audit_witness,
    verify_audit_witness,
)
from stigmerig.pushback import _find_nearest_git_root, _load_or_build_topology, run_pushback_check  # noqa: E402


def _git(repo: Path, *args: str) -> None:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"git {args} failed: {proc.stderr or proc.stdout}"


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "config", "user.name", "Test User")
    (repo / "README.md").write_text("init\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "init")


def test_appsec001_anchor_binds_policy_digest_and_detects_tamper(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    _init_git_repo(ws)
    rig = StigmeRigDB(rig_dir=ws / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    (rig.rig_dir / "rig.json").write_text(json.dumps({"schema_version": "1.0"}), encoding="utf-8")
    rig.log_audit("T-1", "step", "agent-a", "verified", payload="p")
    witness = build_audit_witness(rig.rig_dir)
    anchored = anchor_witness_to_git_tag(rig.rig_dir, witness, "witness-pol-1", sign=False)
    cat = subprocess.run(["git", "-C", str(ws), "cat-file", "tag", "witness-pol-1"], capture_output=True, text=True, check=True)
    body = json.loads(cat.stdout.split("\n\n", 1)[1])
    assert body.get("policy_digest") == witness["policy_digest"]
    # Tampering witness policy_digest while keeping tag must fail verification.
    tampered = json.loads(json.dumps(anchored))
    tampered["policy_digest"]["rig_json_sha256"] = "f" * 64
    ok, _ = _parse_tag_anchor_body(cat.stdout, "witness-pol-1", witness["audit_chain"]["merkle_root"], expected_policy_digest=tampered["policy_digest"])
    assert ok is False


def test_appsec002_corrupt_policy_lock_fails_closed(tmp_path: Path) -> None:
    rig = StigmeRigDB(rig_dir=tmp_path / "r" / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    (rig.rig_dir / "policy.lock.json").write_text("{not valid json", encoding="utf-8")
    res = _collect_policy_digest(rig.rig_dir)
    assert res.get("_error") is not None
    ok, msg = _verify_witness_policy_digest(rig.rig_dir, {"policy_digest": {"rig_json_sha256": None, "policy_lock_floor_sha256": None}})
    assert ok is False
    assert "policy" in msg.lower()


def test_appsec003_witness_cache_key_tracks_policy_and_git_config(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _init_git_repo(ws)
    rig_dir = ws / ".stigmerig"
    rig_dir.mkdir(parents=True)
    rig_json = rig_dir / "rig.json"
    rig_json.write_text('{"schema_version":"1.0"}', encoding="utf-8")
    audit = {"entries": 1, "merkle_root": "a" * 64, "head_hash": "b" * 64}
    k1 = _build_witness_cache_key(rig_dir, audit, "c" * 64, {})
    assert k1 is not None
    rig_json.write_text('{"schema_version":"1.0","enforce_code_health":true}', encoding="utf-8")
    k2 = _build_witness_cache_key(rig_dir, audit, "c" * 64, {})
    assert k2 is not None and k2 != k1


def test_appsec004_git_env_strip_and_no_replace_objects(tmp_path: Path) -> None:
    for var in ("GIT_EXEC_PATH", "GIT_NAMESPACE", "GIT_REPLACE_REF_BASE", "GIT_GRAFT_FILE", "GIT_SHALLOW_FILE", "GIT_CONFIG"):
        assert var in _GIT_ENV_STRIP
    captured: list[list[str]] = []

    def _fake_run(cmd, **kwargs):
        captured.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    with patch("stigmerig.nist_report.subprocess.run", side_effect=_fake_run):
        _run_witness_git(tmp_path, "status")
    assert captured and "--no-replace-objects" in captured[0]


def test_appsec015_mixed_nested_and_root_paths_use_repo_root(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    _init_git_repo(ws)
    nested = ws / "nested"
    _init_git_repo(nested)
    (nested / "a.py").write_text("x=1\n", encoding="utf-8")
    (ws / "auth.py").write_text("y=2\n", encoding="utf-8")
    root = _find_nearest_git_root(ws, ["nested/a.py", "auth.py"])
    assert root == ws.resolve()


def test_appsec016_normpath_blocks_dotdot_glob_bypass(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _init_git_repo(ws)
    rig_dir = ws / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (rig_dir / "rig.json").write_text(json.dumps({"high_friction_globs": ["src/auth/**"]}), encoding="utf-8")
    (ws / "src" / "auth").mkdir(parents=True)
    (ws / "src" / "auth" / "login.py").write_text("x=1\n", encoding="utf-8")
    res = run_pushback_check(rig_dir, ["src/tmp/../auth/login.py"])
    assert "uncheckpointed_high_friction" in res["tripwires"]


def test_appsec017_topology_cache_skips_empty_digest_and_validates_schema(tmp_path: Path) -> None:
    ws = tmp_path / "plain"
    rig_dir = ws / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (ws / "mod.py").write_text("X = 1\n", encoding="utf-8")
    (rig_dir / "topology_cache.json").write_text(
        json.dumps({"pkg_root": str(ws.resolve()), "working_tree_digest": "", "has_cycles": False, "adj": "CORRUPT"}),
        encoding="utf-8",
    )
    topo, has_cycles, _ = _load_or_build_topology(rig_dir, ws, "", 5000.0)
    assert topo != "CORRUPT"
    assert has_cycles is False


def test_r2_h01_nested_git_init_cannot_bypass_main_repo_checkpoint(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    _init_git_repo(ws)
    rig_dir = ws / ".stigmerig"
    rig_dir.mkdir(parents=True)
    (rig_dir / "rig.json").write_text(json.dumps({"high_friction_globs": ["**/auth.py"]}), encoding="utf-8")

    sub = ws / "sub"
    _init_git_repo(sub)
    (sub / "auth.py").write_text("SECRET = 1\n", encoding="utf-8")
    _git(sub, "add", "auth.py")
    _git(sub, "commit", "-m", "sub auth")
    _git(sub, "tag", "checkpoint/fake")

    res = run_pushback_check(rig_dir, ["sub/auth.py"])
    assert "uncheckpointed_high_friction" in res["tripwires"]


def test_r2_h01_nested_gitfile_ignored(tmp_path: Path) -> None:
    ws = tmp_path / "umbrella"
    rig_dir = ws / ".stigmerig"
    rig_dir.mkdir(parents=True)
    sub = ws / "sub"
    sub.mkdir()
    (sub / ".git").write_text("gitdir: ../elsewhere\n", encoding="utf-8")
    (sub / "mod.py").write_text("X = 1\n", encoding="utf-8")

    res = run_pushback_check(rig_dir, ["sub/mod.py"])
    assert res["git_root_rel"] is None
    assert res["git_skipped"] == "no_git_root"


def test_r2_h02_digest_passes_no_ext_diff_and_no_textconv(tmp_path: Path) -> None:
    from stigmerig.gitops import compute_working_tree_digest

    _init_git_repo(tmp_path)
    calls: list[list[str]] = []
    real_run = subprocess.run

    def _spy(cmd, *args, **kwargs):
        if isinstance(cmd, list) and cmd and cmd[0] == "git":
            calls.append(list(cmd))
        return real_run(cmd, *args, **kwargs)

    with patch("stigmerig.gitops.subprocess.run", side_effect=_spy):
        compute_working_tree_digest(tmp_path)

    diff_cmds = [c for c in calls if "diff" in c]
    assert diff_cmds
    for cmd in diff_cmds:
        assert "--no-replace-objects" in cmd
        assert "--no-ext-diff" in cmd
        assert "--no-textconv" in cmd
