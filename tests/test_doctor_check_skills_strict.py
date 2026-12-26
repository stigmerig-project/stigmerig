"""Hermetic unit tests for Cycle 19 Track B (`doctor --check-skills --strict` version-drift gating)."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Dict, Tuple

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, skills_installer  # noqa: E402
from stigmerig.skills_installer import (  # noqa: E402
    SKILL_PACKS,
    _inspect_one_skill,
    _stamp_skill_markdown,
    install_skills,
)


def _setup_drifted_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    name: str,
) -> Tuple[Path, Path]:
    """Init healthy rig, install `pack='all'` at 0.3.3, then bump `_package_version` to 0.3.4."""
    ws_root = tmp_path / name
    rig_dir = ws_root / ".stigmerig"
    assert cli.main(["init", "--profile", "enterprise", "--path", str(rig_dir)]) == 0
    _cfg_p = rig_dir / "rig.json"
    _cfg_d = json.loads(_cfg_p.read_text(encoding="utf-8"))
    _cfg_d.setdefault("mcp", {})["roles"] = {"readonly": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get", "stigmerig_doctor", "stigmerig_policy_check"]}
    _cfg_p.write_text(json.dumps(_cfg_d, indent=2), encoding="utf-8")
    (rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")

    monkeypatch.setattr(skills_installer, "_package_version", lambda: "0.3.3")
    res = install_skills(ws_root, pack="all", harness="auto", scope="project", mode="apply")
    assert res["ok"] is True
    monkeypatch.setattr(skills_installer, "_package_version", lambda: "0.3.4")
    capsys.readouterr()
    return ws_root, rig_dir


def _snapshot_tree(root: Path) -> Dict[Path, Tuple[int, str]]:
    """Capture relative file paths, mtime_ns, and sha256 digests under `root`."""
    return {
        path.relative_to(root): (
            path.stat().st_mtime_ns,
            hashlib.sha256(path.read_bytes()).hexdigest(),
        )
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_pure_version_drift_non_strict_passes_and_inspect_returns_ok(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Pure version drift stays healthy without `--strict`, while `_inspect_one_skill` returns `ok`."""
    ws_root, rig_dir = _setup_drifted_workspace(tmp_path, monkeypatch, capsys, "drift_non_strict")
    skill_root = ws_root / ".agents" / "skills"

    for skill_name in SKILL_PACKS["all"]:
        state = _inspect_one_skill(skill_root, skill_name, "0.3.4")
        assert state["status"] == "ok"
        assert state["installed_version"] == "0.3.3"
        assert state["bundled_version"] == "0.3.4"

    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-skills", "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "healthy"
    assert report["policy_and_hygiene"]["status"] == "PASS"
    assert report["policy_and_hygiene"]["issues"] == []

    skills = report["policy_and_hygiene"]["skills"]
    assert skills["ok"] is True
    assert skills["outdated_count"] == 0
    assert skills["modified_count"] == 0
    assert skills["version_drift_count"] == len(SKILL_PACKS["all"])


def test_pure_version_drift_strict_json_and_zero_disk_writes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`doctor --check-skills --strict --json` warns on pure version drift with zero disk writes."""
    ws_root, rig_dir = _setup_drifted_workspace(tmp_path, monkeypatch, capsys, "drift_strict_json")
    before = _snapshot_tree(ws_root)

    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-skills", "--strict", "--json"])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.err == ""

    report = json.loads(captured.out)
    assert report["status"] == "warn"
    policy = report["policy_and_hygiene"]
    assert policy["status"] == "WARN"
    assert policy["skills"]["version_drift_count"] == len(SKILL_PACKS["all"])

    issues = policy["issues"]
    assert len(issues) == 1
    assert issues[0]["level"] == "WARN"
    assert issues[0]["code"] == "skills_version_drift"
    assert issues[0]["fix"] == "stigmerig install --pack all --sync"
    assert _snapshot_tree(ws_root) == before


@pytest.mark.parametrize("mode", ["text", "markdown", "compact", "fix_preview"])
def test_pure_version_drift_strict_output_formats(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mode: str,
) -> None:
    """All `doctor --check-skills --strict` output formats surface `skills_version_drift` and exit 1."""
    _, rig_dir = _setup_drifted_workspace(tmp_path, monkeypatch, capsys, f"drift_fmt_{mode}")
    flag_map = {
        "text": [],
        "markdown": ["--markdown"],
        "compact": ["--compact"],
        "fix_preview": ["--fix-preview", "--json"],
    }
    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-skills", "--strict", *flag_map[mode]])
    assert rc == 1
    out = capsys.readouterr().out

    if mode == "text":
        assert "[WARN] Policy & Hygiene:" in out
        assert "[WARN] Skills version drift:" in out
        assert "stigmerig install --pack all --sync" in out
    elif mode == "markdown":
        assert "## StigmeRig Doctor (`WARN`)" in out
        assert f"drift:{len(SKILL_PACKS['all'])}@v0.3.4" in out
        assert "`skills_version_drift`" in out
        assert "stigmerig install --pack all --sync" in out
    elif mode == "compact":
        assert "DOCTOR [WARN]" in out
        assert "policy=WARN" in out
        assert "warn=1" in out
    else:
        preview = json.loads(out)
        assert preview["status"] == "warn"
        assert preview["read_only"] is True
        assert preview["warn_count"] == 1
        assert preview["steps"][0]["code"] == "skills_version_drift"
        assert preview["steps"][0]["fix"] == "stigmerig install --pack all --sync"


def test_mixed_missing_and_drifted_skills_strict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """With 1 missing skill and remaining drifted skills, `--strict` fires `skills_version_drift`, not `skills_missing`."""
    ws_root, rig_dir = _setup_drifted_workspace(tmp_path, monkeypatch, capsys, "mixed_missing")
    shutil.rmtree(ws_root / ".agents" / "skills" / "stigmerig-pushback")

    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-skills", "--strict", "--json"])
    assert rc == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "warn"
    policy = report["policy_and_hygiene"]
    assert policy["status"] == "WARN"
    assert policy["skills"]["installed"] == len(SKILL_PACKS["all"]) - 1
    assert policy["skills"]["missing_count"] == 1
    assert policy["skills"]["version_drift_count"] == len(SKILL_PACKS["all"]) - 1

    codes = [iss["code"] for iss in policy["issues"]]
    assert codes == ["skills_version_drift"]
    assert policy["issues"][0]["fix"] == "stigmerig install --pack all --sync"


def test_outdated_plus_version_drift_emits_only_skills_drift(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Outdated skill + version drift emits `skills_drift` without duplicate `skills_version_drift`."""
    ws_root, rig_dir = _setup_drifted_workspace(tmp_path, monkeypatch, capsys, "outdated_drift")
    retro_md = ws_root / ".agents" / "skills" / "stigmerig-retro" / "SKILL.md"
    raw = retro_md.read_text(encoding="utf-8")
    retro_md.write_text(_stamp_skill_markdown(raw + "\n<!-- stale -->\n", "0.3.3"), encoding="utf-8")

    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-skills", "--strict", "--json"])
    assert rc == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "warn"
    policy = report["policy_and_hygiene"]
    assert policy["status"] == "WARN"
    assert policy["skills"]["outdated_count"] == 1
    assert policy["skills"]["version_drift_count"] == len(SKILL_PACKS["all"])

    codes = [iss["code"] for iss in policy["issues"]]
    assert codes == ["skills_drift"]


def test_plain_doctor_strict_without_check_skills_ignores_drifted_skills(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Plain `doctor --strict --json` without `--check-skills` omits `skills` and stays healthy."""
    _, rig_dir = _setup_drifted_workspace(tmp_path, monkeypatch, capsys, "plain_strict")

    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--strict", "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "healthy"
    assert report["policy_and_hygiene"]["status"] == "PASS"
    assert "skills" not in report["policy_and_hygiene"]


def test_post_sync_recovery_clears_version_drift_under_strict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Running `install_skills(..., mode='sync')` resolves drift so `--check-skills --strict` returns 0."""
    ws_root, rig_dir = _setup_drifted_workspace(tmp_path, monkeypatch, capsys, "post_sync")

    sync_res = install_skills(ws_root, pack="all", harness="auto", scope="project", mode="sync")
    assert sync_res["ok"] is True

    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-skills", "--strict", "--json"])
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "healthy"
    assert report["policy_and_hygiene"]["status"] == "PASS"
    assert report["policy_and_hygiene"]["issues"] == []
    assert report["policy_and_hygiene"]["skills"]["version_drift_count"] == 0
