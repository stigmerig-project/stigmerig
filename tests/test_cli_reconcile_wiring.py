"""Red-first CLI wiring tests for worktree prune/recover, press --federate, and lazy startup."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, gitops  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.wave import WorktreeManager  # noqa: E402

_HEAVY_MODULES = (
    "stigmerig.cli_dispatch",
    "stigmerig.health",
    "stigmerig.gitops",
    "stigmerig.traps_engine",
    "stigmerig.versioning",
    "stigmerig.policy",
    "stigmerig.gate",
    "stigmerig.rules",
    "stigmerig.topology",
    "argparse",
)


def _git(cwd: Path, *args: str) -> str:
    """Run git command in cwd and return stripped stdout."""
    proc = subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True)
    return proc.stdout.strip()


def _init_git_and_rig(root: Path) -> tuple[Path, StigmeRigDB]:
    """Initialize a scratch git repo and StigmeRig directory."""
    root.mkdir(parents=True, exist_ok=True)
    for cmd in (
        ("init", "-b", "main"),
        ("config", "user.name", "Test User"),
        ("config", "user.email", "test@example.com"),
        ("config", "commit.gpgsign", "false"),
        ("config", "tag.gpgsign", "false"),
        ("config", "core.fsmonitor", "false"),
    ):
        _git(root, *cmd)
    (root / "base.txt").write_text("base\n", encoding="utf-8")
    _git(root, "add", "base.txt")
    _git(root, "commit", "-m", "init")
    rig = StigmeRigDB(rig_dir=root / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    return root, rig


def test_worktree_prune_and_recover_dry_run_default_apply_mutex_json_and_no_reconcile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """worktree prune and recover default to --dry-run, reject --dry-run+--apply, emit --json, and have no reconcile cmd."""
    parser = cli.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["worktree", "reconcile"])
    with pytest.raises(SystemExit):
        parser.parse_args(["worktree", "prune", "--dry-run", "--apply"])
    with pytest.raises(SystemExit):
        parser.parse_args(["worktree", "recover", "--dry-run", "--apply"])

    repo, rig = _init_git_and_rig(tmp_path / "repo_wt_cli")
    mgr = WorktreeManager(repo_root=repo)
    wt_clean = mgr.create_worktree("TSK-CLI-CLEAN")
    lock_file = repo / ".git" / "index.lock"
    lock_file.write_text("stale\n", encoding="utf-8")

    monkeypatch.setattr(gitops, "find_active_git_processes", lambda _r=None: [])

    # Default worktree recover is dry-run and supports --json
    rc_rec = cli.main(["worktree", "recover", "--root", str(repo), "--json"])
    assert rc_rec == 0
    rec_payload = json.loads(capsys.readouterr().out)
    assert rec_payload["status"] == "DRY_RUN"
    assert lock_file.exists()

    # Default worktree prune is dry-run and supports --json
    rc_prune = cli.main(["--rig-dir", str(rig.rig_dir), "worktree", "prune", "--json"])
    assert rc_prune == 0
    prune_payload = json.loads(capsys.readouterr().out)
    assert prune_payload["dry_run"] is True
    assert wt_clean.exists()

    # --apply mutates cleanly
    rc_rec_apply = cli.main(["worktree", "recover", "--root", str(repo), "--apply", "--json"])
    assert rc_rec_apply == 0
    assert not lock_file.exists()


def test_press_federate_repeatable_rig_allow_personal_and_excludes_sentinel(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """press --federate accepts repeatable --rig and --allow-personal while excluding sentinel repos."""
    _, rig_a = _init_git_and_rig(tmp_path / "repo_a")
    _, rig_b = _init_git_and_rig(tmp_path / "repo_b")
    rig_a.create_task("EP-A", "Public A", tags="epic")
    rig_b.create_task("EP-B", "Public B", tags="epic")
    rig_b.create_task("TSK-PERS-B", "Personal B", parent_id="EP-B", tags="personal")

    vault = tmp_path / "sentinel_vault"
    _, rig_sent = _init_git_and_rig(vault / "secret_repo")
    rig_sent.create_task("EP-SEC", "Secret Epic", tags="epic")
    (vault / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")

    rc = cli.main(
        [
            "--rig-dir",
            str(rig_a.rig_dir),
            "press",
            "--federate",
            "--rig",
            str(rig_a.rig_dir),
            "--rig",
            str(rig_b.rig_dir),
            "--rig",
            str(rig_sent.rig_dir),
            "--allow-personal",
            "--format",
            "json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    repo_ids = {r["repo_id"] for r in payload.get("repos", [])}
    assert "secret_repo" not in repo_ids
    assert any(s.get("rig_dir") == str(rig_sent.rig_dir) for s in payload.get("skipped_repos", []))


def test_lazy_startup_parser_still_excludes_heavy_imports() -> None:
    """`stigmerig --help` exits 0 without importing heavy modules."""
    code = (
        f"import json, sys\nsys.path.insert(0, {str(SRC_DIR)!r})\n"
        "import stigmerig.cli as cli\n"
        "rc = 0\n"
        "try:\n"
        "    rc = cli.main(['--help'])\n"
        "except SystemExit as exc:\n"
        "    rc = int(exc.code or 0)\n"
        f"mods = {{m: (m in sys.modules) for m in {_HEAVY_MODULES!r}}}\n"
        "print('__PROBE__=' + json.dumps({'rc': rc, 'mods': mods}))"
    )
    proc = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0
    marker = next((ln for ln in proc.stdout.splitlines() if ln.startswith("__PROBE__=")), "")
    assert marker
    data = json.loads(marker.split("=", 1)[1])
    assert data["rc"] == 0
    for mod, loaded in data["mods"].items():
        assert loaded is False, f"Unexpected eager import on --help: {mod}"
