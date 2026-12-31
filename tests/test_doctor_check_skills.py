"""Hermetic unit tests for Cycle 14 Track B (`doctor --check-skills` and `summarize_installed_skills`)."""

from __future__ import annotations

import builtins
import hashlib
import json
import sys
from pathlib import Path
from typing import Dict, Tuple

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli, skills_installer  # noqa: E402
from stigmerig.cli_dispatch import (  # noqa: E402
    build_single_stateless_parser,
    try_fast_stateless_argv,
)
from stigmerig.db import estimate_text_tokens  # noqa: E402
from stigmerig.doctor import format_doctor_text, run_rig_doctor  # noqa: E402
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402
from stigmerig.skills_installer import (  # noqa: E402
    SKILL_PACKS,
    _extract_stamp_version,
    _inspect_one_skill,
    _package_version,
    _stamp_skill_markdown,
    install_skills,
    summarize_installed_skills,
)


def _init_healthy_workspace(tmp_path: Path, name: str = "ws") -> Tuple[Path, Path]:
    """Create a healthy workspace with initialized `.stigmerig` and empty `traps.json`."""
    ws_root = tmp_path / name
    rig_dir = ws_root / ".stigmerig"
    rc = cli.main(["init", "--profile", "enterprise", "--path", str(rig_dir)])
    assert rc == 0
    _cfg_p = rig_dir / "rig.json"
    _cfg_d = json.loads(_cfg_p.read_text(encoding="utf-8"))
    _cfg_d.setdefault("mcp", {})["roles"] = {"readonly": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get", "stigmerig_doctor", "stigmerig_policy_check"]}
    _cfg_p.write_text(json.dumps(_cfg_d, indent=2), encoding="utf-8")
    (rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")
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


def test_extract_stamp_version_and_inspect_one_skill_variants(tmp_path: Path) -> None:
    """`_extract_stamp_version` and `_inspect_one_skill` track installed vs bundled versions."""
    assert _extract_stamp_version("no frontmatter here") is None
    assert _extract_stamp_version("---\nname: x\n---\n\nbody\n") is None
    stamped = _stamp_skill_markdown("---\nname: x\n---\n# Title\n", "0.9.1")
    assert _extract_stamp_version(stamped) == "0.9.1"

    ws_root = tmp_path / "inspect_ws"
    ws_root.mkdir(parents=True, exist_ok=True)
    res = install_skills(ws_root, pack="all", harness="antigravity", scope="project", mode="apply")
    assert res["ok"] is True

    skill_root = ws_root / ".agents" / "skills"
    bundled_ver = _package_version()

    ok_state = _inspect_one_skill(skill_root, "stigmerig", bundled_ver)
    assert ok_state["status"] == "ok"
    assert ok_state["installed_version"] == bundled_ver
    assert ok_state["bundled_version"] == bundled_ver

    missing_state = _inspect_one_skill(skill_root, "stigmerig-retro", "9.9.9")
    assert missing_state["status"] == "ok"

    # Remove one skill directory -> missing
    (skill_root / "stigmerig-pushback" / "SKILL.md").unlink()
    missing_md_state = _inspect_one_skill(skill_root, "stigmerig-pushback", bundled_ver)
    assert missing_md_state["status"] == "modified"
    assert missing_md_state["installed_version"] is None

    # Re-stamp one skill with different content and older version -> outdated + installed_version
    retro_md = skill_root / "stigmerig-retro" / "SKILL.md"
    raw_retro = retro_md.read_text(encoding="utf-8")
    retro_md.write_text(_stamp_skill_markdown(raw_retro + "\n<!-- old -->\n", "0.1.0"), encoding="utf-8")
    outdated_state = _inspect_one_skill(skill_root, "stigmerig-retro", bundled_ver)
    assert outdated_state["status"] == "outdated"
    assert outdated_state["installed_version"] == "0.1.0"
    assert outdated_state["bundled_version"] == bundled_ver


def test_doctor_default_omits_skills_and_preserves_4_chunk_shape(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Default `doctor` (`check_skills=False`) omits `skills` from `policy_and_hygiene`."""
    ws_root, rig_dir = _init_healthy_workspace(tmp_path, "default_shape")
    install_skills(ws_root, pack="all", harness="antigravity", scope="project", mode="apply")
    capsys.readouterr()

    report = run_rig_doctor(rig_dir)
    assert set(report.keys()) == {
        "status",
        "elapsed_ms",
        "state_and_audit",
        "policy_and_hygiene",
        "queue_and_leases",
        "stale_worktree_count",
        "stale_worktree_disk_mb",
        "verdict",
    }
    assert "skills" not in report["policy_and_hygiene"]
    assert "skills=ok:" not in format_doctor_text(report)

    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert "skills" not in payload["policy_and_hygiene"]
    dict_chunks = [k for k, v in payload.items() if isinstance(v, dict)]
    assert dict_chunks == ["state_and_audit", "policy_and_hygiene", "queue_and_leases", "verdict"]


def test_doctor_check_skills_healthy_project_zero_mutation_and_4_chunks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`doctor --check-skills --json` on healthy installed skills reports all ok with zero disk writes."""
    ws_root, rig_dir = _init_healthy_workspace(tmp_path, "healthy_skills")
    apply_res = install_skills(ws_root, pack="all", harness="auto", scope="project", mode="apply")
    assert apply_res["ok"] is True
    capsys.readouterr()

    before = _snapshot_tree(ws_root)

    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-skills", "--json"])
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""

    report = json.loads(captured.out)
    assert report["status"] == "healthy"
    assert [k for k, v in report.items() if isinstance(v, dict)] == [
        "state_and_audit",
        "policy_and_hygiene",
        "queue_and_leases",
        "verdict",
    ]

    skills = report["policy_and_hygiene"]["skills"]
    assert skills["ok"] is True
    assert skills["total"] == len(SKILL_PACKS["all"])
    assert skills["installed"] == skills["total"]
    assert skills["ok_count"] == skills["total"]
    assert skills["outdated_count"] == 0
    assert skills["modified_count"] == 0
    assert skills["missing_count"] == 0
    assert skills["version_drift_count"] == 0
    assert "results" not in skills

    after = _snapshot_tree(ws_root)
    assert after == before


def test_doctor_check_skills_drift_detection_text_and_strict_exit_1(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Modified or outdated SKILL.md triggers WARN `skills_drift`, text line suffix, and `--strict` exit 1."""
    ws_root, rig_dir = _init_healthy_workspace(tmp_path, "drift_skills")
    apply_res = install_skills(ws_root, pack="all", harness="auto", scope="project", mode="apply")
    assert apply_res["ok"] is True
    capsys.readouterr()

    # Local edit without updating stamp -> modified
    core_md = ws_root / ".agents" / "skills" / "stigmerig" / "SKILL.md"
    core_md.write_text(core_md.read_text(encoding="utf-8") + "\nlocal customization\n", encoding="utf-8")

    # Re-stamped with different content + older version -> outdated + version_drift
    retro_md = ws_root / ".agents" / "skills" / "stigmerig-retro" / "SKILL.md"
    retro_raw = retro_md.read_text(encoding="utf-8")
    retro_md.write_text(_stamp_skill_markdown(retro_raw + "\n<!-- stale -->\n", "0.0.1"), encoding="utf-8")

    summary = summarize_installed_skills(ws_root, pack="all", harness="auto", scope="project")
    assert summary["ok"] is False
    assert summary["modified_count"] == 1
    assert summary["outdated_count"] == 1
    assert summary["version_drift_count"] == 1
    assert "0.0.1" in summary["installed_versions"]

    rc_json = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-skills", "--json"])
    assert rc_json == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "warn"
    assert report["policy_and_hygiene"]["status"] == "WARN"
    assert report["policy_and_hygiene"]["skills"]["modified_count"] == 1
    assert report["policy_and_hygiene"]["skills"]["outdated_count"] == 1
    assert report["policy_and_hygiene"]["skills"]["version_drift_count"] == 1

    drift_issues = [
        iss
        for iss in report["policy_and_hygiene"]["issues"]
        if iss["code"] == "skills_drift"
    ]
    assert len(drift_issues) == 1
    assert drift_issues[0]["level"] == "WARN"
    assert drift_issues[0]["fix"] == "stigmerig install --pack all --sync"

    rendered = format_doctor_text(report)
    policy_line = next(ln for ln in rendered.splitlines() if "Policy & Hygiene:" in ln)
    expected_ver = report["policy_and_hygiene"]["skills"]["bundled_version"]
    expected_ok = report["policy_and_hygiene"]["skills"]["ok_count"]
    assert (
        f"skills=ok:{expected_ok}/outdated:1/modified:1/missing:0@v{expected_ver}"
        in policy_line
    )
    assert "[WARN] Skills drift: outdated=1 modified=1 -> stigmerig install --pack all --sync" in rendered

    rc_strict = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-skills", "--strict"])
    assert rc_strict == 1
    strict_out = capsys.readouterr().out
    assert "skills=ok:" in strict_out


def test_doctor_check_skills_missing_skills_warns_with_apply_fix(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Empty `.agents/skills` emits WARN `skills_missing` with `--apply` remediation hint."""
    ws_root, rig_dir = _init_healthy_workspace(tmp_path, "missing_skills")
    (ws_root / ".agents" / "skills").mkdir(parents=True, exist_ok=True)
    capsys.readouterr()

    rc_json = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-skills", "--json"])
    assert rc_json == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "warn"
    assert report["policy_and_hygiene"]["status"] == "WARN"

    skills = report["policy_and_hygiene"]["skills"]
    assert skills["ok"] is False
    assert skills["installed"] == 0
    assert skills["missing_count"] == skills["total"]
    assert skills["total"] == len(SKILL_PACKS["all"])

    missing_issues = [
        iss
        for iss in report["policy_and_hygiene"]["issues"]
        if iss["code"] == "skills_missing"
    ]
    assert len(missing_issues) == 1
    assert missing_issues[0]["level"] == "WARN"
    assert missing_issues[0]["fix"] == "stigmerig install --pack all --apply"

    rc_strict = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-skills", "--strict"])
    assert rc_strict == 1
    capsys.readouterr()


@pytest.mark.parametrize("exc_cls", [ValueError, OSError])
def test_doctor_check_skills_value_and_os_error_fail_without_traceback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    exc_cls: type[Exception],
) -> None:
    """`ValueError` or `OSError` from `summarize_installed_skills` yields FAIL `skills_unsafe_path` and exit 1."""
    _, rig_dir = _init_healthy_workspace(tmp_path, f"err_{exc_cls.__name__}")
    capsys.readouterr()

    def _raise_boom(*args: object, **kwargs: object) -> dict:
        raise exc_cls("simulated unsafe skill path")

    monkeypatch.setattr(skills_installer, "summarize_installed_skills", _raise_boom)

    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-skills", "--json"])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "Traceback" not in captured.out

    report = json.loads(captured.out)
    assert report["status"] == "critical"
    assert report["policy_and_hygiene"]["status"] == "FAIL"
    assert report["policy_and_hygiene"]["skills"]["ok"] is False
    assert report["policy_and_hygiene"]["skills"]["error_type"] == exc_cls.__name__
    assert any(
        iss["level"] == "FAIL" and iss["code"] == "skills_unsafe_path"
        for iss in report["policy_and_hygiene"]["issues"]
    )


def test_doctor_check_skills_import_error_resilience(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`ImportError` while loading `skills_installer` yields FAIL `skills_unsafe_path`, exit 1, zero traceback."""
    _, rig_dir = _init_healthy_workspace(tmp_path, "err_import")
    capsys.readouterr()

    real_import = builtins.__import__

    def _fail_skills_import(
        name: str,
        globals: dict | None = None,
        locals: dict | None = None,
        fromlist: tuple = (),
        level: int = 0,
    ) -> object:
        if name == "stigmerig.skills_installer":
            raise ImportError("simulated missing skills_installer")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", _fail_skills_import)

    rc = cli.main(["--rig-dir", str(rig_dir), "doctor", "--check-skills"])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.err == ""
    assert "Traceback" not in captured.out
    assert "Skills check failed: ImportError" in captured.out


@pytest.mark.parametrize(
    "argv",
    [
        ["doctor", "--check-skills"],
        ["doctor", "--check-skills", "--json"],
        ["doctor", "--check-skills", "--strict"],
        ["--rig-dir", "/tmp/custom_rig", "doctor", "--check-skills", "--json"],
    ],
)
def test_doctor_check_skills_fast_path_parser_parity(argv: list[str]) -> None:
    """`try_fast_stateless_argv` matches `build_parser()` and `build_single_stateless_parser('doctor')`."""
    fast_ns = try_fast_stateless_argv(argv)
    assert fast_ns is not None

    full_ns = cli.build_parser().parse_args(argv)
    single_ns = build_single_stateless_parser("doctor").parse_args(argv)

    assert vars(fast_ns) == vars(full_ns)
    assert vars(fast_ns) == vars(single_ns)
    assert fast_ns.check_skills is True


def test_guide_doctor_topic_includes_check_skills_and_l1_budget(tmp_path: Path) -> None:
    """`GUIDE_TOPICS['doctor']` documents `--check-skills` and `skills`, while L1 remains <= 250 tokens."""
    doc_topic = GUIDE_TOPICS["doctor"]
    assert "--check-skills" in doc_topic["flags"]
    assert any("--check-skills" in cmd for cmd in doc_topic["commands"])
    assert "skills" in doc_topic["json_keys"]

    l1 = render_guide(rig_dir=tmp_path / ".stigmerig", tier="L1")
    assert estimate_text_tokens(l1)["estimated_tokens_composite"] <= 250
