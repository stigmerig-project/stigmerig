"""Red-first tests for gate --ci-watch and doctor --check-python-compat CLI wiring (A3.1)."""

from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess

import pytest

from stigmerig import cli
from stigmerig.db import StigmeRigDB


def _init_git_rig(tmp_path: Path) -> Path:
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
    (rig_dir / "rig.json").write_text(json.dumps({"enforce_code_health": True}), encoding="utf-8")
    return rig_dir


def test_gate_ci_watch_green_writes_github_receipt(tmp_path: Path, monkeypatch, capsys) -> None:
    rig_dir = _init_git_rig(tmp_path)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=rig_dir.parent, text=True).strip()
    monkeypatch.setattr(
        "stigmerig.ci_watch.watch_github_ci",
        lambda **_: {"ok": True, "exit_code": 0, "status": "green", "reason": "ok", "head_sha": sha, "run_id": "9001", "digest": ""},
    )
    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(rig_dir), "gate", "--ci-watch", "--ref", sha, "--timeout", "10", "--agent", "ci/bot", "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    assert len(out.encode("utf-8")) < 8192
    data = json.loads(out)
    assert data["provider"] == "github"
    assert data["receipt"]["run_id"] == "9001"
    with closing(sqlite3.connect(str(rig_dir / "audit.db"))) as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='ci_verified'").fetchone()[0]
    assert cnt == 1


def test_gate_ci_watch_red_returns_1_without_audit_row(tmp_path: Path, monkeypatch, capsys) -> None:
    rig_dir = _init_git_rig(tmp_path)
    monkeypatch.setattr(
        "stigmerig.ci_watch.watch_github_ci",
        lambda **_: {"ok": False, "exit_code": 1, "status": "red", "reason": "failure", "head_sha": "e" * 40, "run_id": "9002", "digest": "tests/t.py::test_x"},
    )
    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(rig_dir), "gate", "--ci-watch", "--ref", "e" * 40, "--json"])
    assert rc == 1
    with closing(sqlite3.connect(str(rig_dir / "audit.db"))) as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='ci_verified'").fetchone()[0]
    assert cnt == 0


def test_doctor_check_python_compat_requires_release_check(tmp_path: Path, capsys) -> None:
    rig_dir = _init_git_rig(tmp_path)
    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-python-compat"])
    assert rc != 0
    assert "--release-check" in capsys.readouterr().err


def test_doctor_release_check_with_python_compat(tmp_path: Path, capsys) -> None:
    rig_dir = _init_git_rig(tmp_path)
    src = rig_dir.parent / "src" / "pkg"
    src.mkdir(parents=True)
    (src / "ok.py").write_text("x = 1\n", encoding="utf-8")
    capsys.readouterr()
    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--release-check", "--check-python-compat", "--json"])
    assert rc in (0, 1)
    out = capsys.readouterr().out
    assert len(out.encode("utf-8")) < 8192
    data = json.loads(out)
    assert any(c["id"] == "python_compat" for c in data["checks"])


def test_doctor_release_check_default_skips_python_compat(tmp_path: Path, monkeypatch, capsys) -> None:
    rig_dir = _init_git_rig(tmp_path)
    called = []
    monkeypatch.setattr("stigmerig.pycompat.check_python_compat", lambda *a, **k: called.append(1))
    capsys.readouterr()
    cli.main(["--rig-dir", str(rig_dir), "doctor", "--release-check", "--json"])
    assert called == []
