"""Red-first tests for gate --ci-record local CI receipt (A2.1)."""

from __future__ import annotations

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess

from stigmerig import cli
from stigmerig.db import StigmeRigDB


def _init_git_rig(tmp_path: Path, rig_cfg: dict | None = None) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo / ".gitignore").write_text(".stigmerig/\nAGENTS.md\nCONTEXT.md\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py", ".gitignore"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=repo, check=True)
    rig_dir = repo / ".stigmerig"
    StigmeRigDB(rig_dir).init_rig()
    cfg = rig_cfg if rig_cfg is not None else {"enforce_code_health": True}
    (rig_dir / "rig.json").write_text(json.dumps(cfg), encoding="utf-8")
    return rig_dir


def _count_ci_rows(rig_dir: Path) -> list[dict]:
    with closing(sqlite3.connect(str(rig_dir / "audit.db"))) as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute("SELECT * FROM audit_log WHERE action = 'ci_verified'").fetchall()]


def test_ci_record_clean_tree_writes_worm_receipt(tmp_path: Path, capsys) -> None:
    rig_dir = _init_git_rig(tmp_path)
    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(rig_dir), "gate", "--ci-record", "--provider", "local", "--agent", "qa/local", "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    assert len(out.encode("utf-8")) < 8192
    data = json.loads(out)
    assert data["ok"] is True
    assert data["provider"] == "local"
    receipt = data["receipt"]
    for k in ("head_sha", "tree_sha", "run_id", "provider", "verifier_id"):
        assert receipt.get(k)
    assert receipt["provider"] == "local"
    assert receipt["verifier_id"] == "qa/local"
    rows = _count_ci_rows(rig_dir)
    assert len(rows) == 1
    expected_hash = hashlib.sha256(json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    assert rows[0]["payload_hash"] == expected_hash
    assert cli.main(["--rig-dir", str(rig_dir), "audit", "verify", "--json"]) == 0


def test_ci_record_dirty_tree_fails_closed_exit_2(tmp_path: Path, capsys) -> None:
    rig_dir = _init_git_rig(tmp_path)
    (rig_dir.parent / "dirty.txt").write_text("oops\n", encoding="utf-8")
    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(rig_dir), "gate", "--ci-record", "--provider", "local", "--agent", "qa/local", "--json"])
    assert rc == 2
    assert _count_ci_rows(rig_dir) == []


def test_ci_record_missing_agent_fails_closed_exit_2(tmp_path: Path, capsys) -> None:
    rig_dir = _init_git_rig(tmp_path)
    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(rig_dir), "gate", "--ci-record", "--provider", "local", "--json"])
    assert rc == 2
    assert _count_ci_rows(rig_dir) == []


def test_ci_record_enterprise_rejects_local_with_fix_hint(tmp_path: Path, capsys) -> None:
    cfg = {
        "enforce_code_health": True,
        "ci": {"provider": "github", "require_remote": True, "required_workflows": ["test.yml"]},
    }
    rig_dir = _init_git_rig(tmp_path, rig_cfg=cfg)
    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(rig_dir), "gate", "--ci-record", "--provider", "local", "--agent", "qa/local"])
    assert rc == 2
    out = capsys.readouterr().out
    assert "Fix:" in out
    assert _count_ci_rows(rig_dir) == []
