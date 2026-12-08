"""Hermetic tests for stigmerig.health honoring .stigmerig/rig.json scan exclusions."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

import stigmerig.cli as cli


def _violating_py() -> str:
    """Return Python code violating LOC (>60), CC (>15), and params (>6) ceilings."""
    branches = "\n".join(f"    if a == {idx}:\n        total += {idx}" for idx in range(18))
    padding = "\n".join(f"    total += {idx}" for idx in range(28))
    return (
        "def severe_violator(a, b, c, d, e, f, g, h):\n"
        "    total = b + c + d + e + f + g + h\n"
        f"{branches}\n"
        f"{padding}\n"
        "    return total\n"
    )


def _write_rig_config(root: Path) -> None:
    """Write .stigmerig/rig.json with exclude_dirs, exclude_rel_prefixes, and sentinel_files."""
    rig_dir = root / ".stigmerig"
    rig_dir.mkdir(parents=True, exist_ok=True)
    cfg = {
        "scan": {
            "exclude_dirs": ["vendor_cache"],
            "exclude_rel_prefixes": ["generated/legacy"],
            "sentinel_files": ["SKIP_SCAN.marker"],
        }
    }
    (rig_dir / "rig.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def _write_file(path: Path, content: str) -> None:
    """Write text to path, creating parent directories if needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_rig_workspace(root: Path) -> Path:
    """Populate a workspace with clean sources and violating files in excluded paths."""
    _write_rig_config(root)
    _write_file(root / "src" / "clean.py", "def ok(x):\n    return x\n")
    _write_file(root / "generated" / "active.py", "def active(y):\n    return y + 1\n")
    _write_file(root / "vendor_cache" / "bad_dir.py", _violating_py())
    _write_file(root / "generated" / "legacy" / "bad_pref.py", _violating_py())
    _write_file(root / "vault" / "SKIP_SCAN.marker", "skip\n")
    _write_file(root / "vault" / "nested" / "bad_sent.py", _violating_py())
    return root


def _git_init_and_commit(repo: Path, message: str = "init") -> None:
    """Initialize a hermetic git repo and commit all files."""
    if not (repo / ".git").exists():
        subprocess.run(["git", "init", "-b", "main"], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=str(repo), check=True, capture_output=True)
    subprocess.run(
        ["git", "-c", "user.name=Test User", "-c", "user.email=test@example.com", "commit", "-m", message],
        cwd=str(repo),
        check=True,
        capture_output=True,
    )


def _run_cli_json(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
) -> tuple[int, dict[str, Any]]:
    """Invoke stigmerig CLI with STIGMERIG_ROOT cleared and parse JSON output."""
    monkeypatch.delenv("STIGMERIG_ROOT", raising=False)
    rc = cli.main(argv)
    out = capsys.readouterr().out
    return rc, json.loads(out)


def test_health_scan_skips_excluded_and_sentinel_dirs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """health scan skips files in exclude_dirs, exclude_rel_prefixes, and sentinel trees."""
    _write_rig_workspace(tmp_path)
    rc, payload = _run_cli_json(
        monkeypatch,
        capsys,
        ["health", "scan", "--root", str(tmp_path), "--json"],
    )
    assert rc == 0
    assert payload["ok"] is True
    assert payload["violations"] == []
    assert payload["units_checked"] == 2


def test_health_scan_single_blocked_file_returns_zero_units(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """health scan on a single excluded or sentinel-protected file checks zero units."""
    _write_rig_workspace(tmp_path)
    blocked_targets = [
        tmp_path / "vendor_cache" / "bad_dir.py",
        tmp_path / "generated" / "legacy" / "bad_pref.py",
        tmp_path / "vault" / "nested" / "bad_sent.py",
    ]
    for target in blocked_targets:
        rc, payload = _run_cli_json(
            monkeypatch,
            capsys,
            ["health", "scan", "--root", str(target), "--json"],
        )
        assert rc == 0
        assert payload["ok"] is True
        assert payload["units_checked"] == 0
        assert payload["violations"] == []


def test_health_scan_churn_excludes_rig_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """health scan --churn-days excludes committed files inside excluded/sentinel dirs."""
    _write_rig_workspace(tmp_path)
    _git_init_and_commit(tmp_path)
    rc, payload = _run_cli_json(
        monkeypatch,
        capsys,
        ["health", "scan", "--root", str(tmp_path), "--churn-days", "30", "--json"],
    )
    assert rc == 0
    assert payload["ok"] is True
    churn_paths = {item["path"] for item in payload["churn"]["top_churn_files"]}
    assert "src/clean.py" in churn_paths
    assert "generated/active.py" in churn_paths
    assert "vendor_cache/bad_dir.py" not in churn_paths
    assert "generated/legacy/bad_pref.py" not in churn_paths
    assert "vault/nested/bad_sent.py" not in churn_paths


def test_health_diff_ignores_excluded_and_sentinel_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """health diff ignores modified and untracked violators in excluded/sentinel dirs."""
    _write_rig_config(tmp_path)
    _write_file(tmp_path / "src" / "clean.py", "def ok(x):\n    return x\n")
    _write_file(tmp_path / "vendor_cache" / "tracked_bad.py", "def small():\n    return 1\n")
    _git_init_and_commit(tmp_path)

    _write_file(tmp_path / "vendor_cache" / "tracked_bad.py", _violating_py())
    _write_file(tmp_path / "vendor_cache" / "untracked_bad.py", _violating_py())
    _write_file(tmp_path / "generated" / "legacy" / "untracked_bad.py", _violating_py())
    _write_file(tmp_path / "vault" / "SKIP_SCAN.marker", "skip\n")
    _write_file(tmp_path / "vault" / "nested" / "untracked_bad.py", _violating_py())

    rc, payload = _run_cli_json(
        monkeypatch,
        capsys,
        ["health", "diff", "--root", str(tmp_path), "--json"],
    )
    assert rc == 0
    assert payload["ok"] is True
    assert payload["units_checked"] == 0
    assert payload["violations"] == []


def test_health_topology_excludes_cycles_in_rig_exclusions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """health topology --fail-on-cycles ignores import cycles in excluded/sentinel dirs."""
    _write_rig_config(tmp_path)
    _write_file(tmp_path / "src" / "helper.py", "def val():\n    return 1\n")
    _write_file(tmp_path / "src" / "main.py", "import helper\n")

    for base in (
        tmp_path / "vendor_cache",
        tmp_path / "generated" / "legacy",
        tmp_path / "vault" / "nested",
    ):
        _write_file(base / "cyc_a.py", "import cyc_b\n")
        _write_file(base / "cyc_b.py", "import cyc_a\n")
    _write_file(tmp_path / "vault" / "SKIP_SCAN.marker", "skip\n")

    rc, payload = _run_cli_json(
        monkeypatch,
        capsys,
        ["health", "topology", "--root", str(tmp_path), "--fail-on-cycles", "--json"],
    )
    assert rc == 0
    assert payload["ok"] is True
    assert payload["cycles"] == []
    assert payload["total_nodes"] == 2
    assert payload["total_edges"] == 1


def test_build_filter_sets_preserves_sentinel_filename_case() -> None:
    """Sentinel filenames preserve exact case so case-sensitive filesystems match markers."""
    from stigmerig import health

    _, _, sentinels = health._build_filter_sets(
        {"sentinel_files": ["SKIP_SCAN.marker", "DO_NOT_READ_UNLESS_REQUESTED.md"]}
    )
    assert sentinels == {"SKIP_SCAN.marker", "DO_NOT_READ_UNLESS_REQUESTED.md"}
