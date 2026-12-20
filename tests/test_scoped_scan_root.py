"""Red-First tests for scoped scan roots and secrets scan --max-files guard."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from stigmerig import cli
from stigmerig.leaks import scan_secrets_in_paths


def _make_rig(repo: Path) -> Path:
    rig_dir = repo / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    (rig_dir / "rig.json").write_text(json.dumps({"version": "0.6.0"}), encoding="utf-8")
    return rig_dir


def test_secrets_scan_scopes_to_explicit_rig_dir_from_parent_cwd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    parent = tmp_path / "workspace"
    subrepo = parent / "subrepo"
    rig_dir = _make_rig(subrepo)
    (subrepo / "clean.py").write_text("X = 1\n", encoding="utf-8")
    (parent / "sibling").mkdir(parents=True)
    (parent / "sibling" / "secret.txt").write_text("API_KEY = 'sk-" + "A" * 30 + "'\n", encoding="utf-8")

    monkeypatch.chdir(parent)
    rc = cli.main(["--rig-dir", str(rig_dir), "secrets", "scan", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["ok"] is True
    assert out["scanned_files"] == 1
    assert out["findings"] == []


def test_secrets_scan_explicit_root_overrides_rig_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    parent = tmp_path / "workspace"
    subrepo = parent / "subrepo"
    other = parent / "other"
    rig_dir = _make_rig(subrepo)
    (subrepo / "a.py").write_text("X = 1\n", encoding="utf-8")
    other.mkdir(parents=True)
    (other / "b.py").write_text("Y = 2\n", encoding="utf-8")
    (other / "c.py").write_text("Z = 3\n", encoding="utf-8")

    monkeypatch.chdir(parent)
    rc = cli.main(["--rig-dir", str(rig_dir), "secrets", "scan", "--root", str(other), "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["scanned_files"] == 2


def test_secrets_scan_env_stigmerig_root_does_not_reroot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    parent = tmp_path / "workspace"
    subrepo = parent / "subrepo"
    target = parent / "target"
    rig_dir = _make_rig(subrepo)
    (subrepo / "a.py").write_text("X = 1\n", encoding="utf-8")
    (subrepo / "b.py").write_text("Y = 2\n", encoding="utf-8")
    target.mkdir(parents=True)
    (target / "only.py").write_text("Z = 3\n", encoding="utf-8")

    monkeypatch.setenv("STIGMERIG_ROOT", str(rig_dir))
    monkeypatch.chdir(target)
    rc = cli.main(["secrets", "scan", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["scanned_files"] == 1


def test_secrets_scan_max_files_abort_and_allow_override(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = tmp_path / "bigrepo"
    repo.mkdir()
    for i in range(5):
        (repo / f"f{i}.py").write_text(f"V = {i}\n", encoding="utf-8")

    rc = cli.main(["secrets", "scan", "--root", str(repo), "--max-files", "3", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert out["ok"] is False
    assert out["aborted_reason"] == "max_files_exceeded"
    assert out["max_files"] == 3
    assert out["scanned_files"] >= 4
    assert out["findings"] == []
    assert out["warnings"] == []

    rc2 = cli.main(["secrets", "scan", "--root", str(repo), "--max-files", "3", "--allow-large-root", "--json"])
    out2 = json.loads(capsys.readouterr().out)
    assert rc2 == 0
    assert out2["ok"] is True
    assert out2["scanned_files"] == 5


@pytest.mark.parametrize("bad_limit", ["0", "-5"])
def test_secrets_scan_rejects_nonpositive_max_files(tmp_path: Path, bad_limit: str) -> None:
    rc = cli.main(["secrets", "scan", "--root", str(tmp_path), "--max-files", bad_limit, "--json"])
    assert rc == 1


def test_scan_secrets_in_paths_rejects_bool_max_files(tmp_path: Path) -> None:
    with pytest.raises((ValueError, TypeError)):
        scan_secrets_in_paths(tmp_path, max_files=True)


def test_health_scan_and_topology_scope_to_explicit_rig_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    parent = tmp_path / "workspace"
    subrepo = parent / "subrepo"
    rig_dir = _make_rig(subrepo)
    (subrepo / "mod.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    (parent / "outside.py").write_text(
        "def huge(a, b, c, d, e, f, g, h):\n" + "    x = 1\n" * 65 + "    return x\n",
        encoding="utf-8",
    )

    monkeypatch.chdir(parent)
    rc_scan = cli.main(["--rig-dir", str(rig_dir), "health", "scan", "--json"])
    out_scan = json.loads(capsys.readouterr().out)
    assert rc_scan == 0
    assert out_scan["ok"] is True
    assert out_scan["units_checked"] == 1

    rc_topo = cli.main(["--rig-dir", str(rig_dir), "health", "topology", "--json"])
    out_topo = json.loads(capsys.readouterr().out)
    assert rc_topo == 0
    assert out_topo["total_nodes"] == 1
