"""Hermetic unit tests for Cycle 26 `stigmerig doctor --output <path>`."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.cli_dispatch import (  # noqa: E402
    _fast_parse_doctor,
    build_single_stateless_parser,
    try_fast_stateless_argv,
)
from stigmerig.db import estimate_text_tokens  # noqa: E402
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402


def _init_rig(root: Path, name: str, *, with_traps: bool = True) -> Path:
    rig_dir = root / name / ".stigmerig"
    rc = cli.main(["init", "--profile", "enterprise", "--path", str(rig_dir)])
    assert rc == 0
    _cfg_p = rig_dir / "rig.json"
    _cfg_d = json.loads(_cfg_p.read_text(encoding="utf-8"))
    _cfg_d.setdefault("mcp", {})["roles"] = {"readonly": ["stigmerig_guide", "stigmerig_task_list", "stigmerig_task_get", "stigmerig_doctor", "stigmerig_policy_check"]}
    _cfg_p.write_text(json.dumps(_cfg_d, indent=2), encoding="utf-8")
    if with_traps:
        (rig_dir / "traps.json").write_text('{"version": 1, "traps": []}\n', encoding="utf-8")
    return rig_dir


def test_doctor_markdown_output_writes_redacted_file_and_preserves_strict_exit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`doctor --markdown --strict --output` writes redacted Markdown and keeps strict exit codes."""
    healthy_rig = _init_rig(tmp_path, "healthy_out")
    healthy_file = tmp_path / "reports" / "healthy.md"
    capsys.readouterr()

    rc_ok = cli.main(
        ["--rig-dir", str(healthy_rig), "doctor", "--markdown", "--strict", "--output", str(healthy_file)]
    )
    assert rc_ok == 0
    assert "Wrote doctor report to" in capsys.readouterr().out
    healthy_md = healthy_file.read_text(encoding="utf-8")
    assert "## StigmeRig Doctor" in healthy_md
    assert "(`HEALTHY`)" in healthy_md
    assert str(healthy_rig) not in healthy_md

    warn_rig = _init_rig(tmp_path, "canary_warn_rig_42")
    (warn_rig / "rig.json").unlink()
    warn_file = tmp_path / "reports" / "warn.md"
    capsys.readouterr()

    rc_warn = cli.main(
        ["--rig-dir", str(warn_rig), "doctor", "--markdown", "--strict", "--output", str(warn_file)]
    )
    assert rc_warn == 1
    assert "Wrote doctor report to" in capsys.readouterr().out
    warn_md = warn_file.read_text(encoding="utf-8")
    assert "## StigmeRig Doctor (`WARN`)" in warn_md
    assert "### Remediation" in warn_md
    assert "--rig-dir <rig_dir>" in warn_md
    assert "canary_warn_rig_42" not in warn_md
    assert str(warn_rig) not in warn_md


def test_doctor_output_supports_json_fix_preview_and_compact_via_fast_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`_fast_parse_doctor` and `cli.main` support `--output` across `--json`, `--fix-preview --json`, and `--compact`."""
    ns_space = _fast_parse_doctor(None, ["--json", "--output", "out.json"])
    assert ns_space is not None and ns_space.output == "out.json" and ns_space.json is True

    ns_eq = _fast_parse_doctor("/tmp/r", ["--fix-preview", "--json", "--output=fp.json"])
    assert ns_eq is not None and ns_eq.output == "fp.json" and ns_eq.rig_dir == "/tmp/r"
    assert ns_eq.fix_preview is True and ns_eq.json is True

    assert _fast_parse_doctor(None, ["--output"]) is None
    assert _fast_parse_doctor(None, ["--json", "--output"]) is None

    argv = ["doctor", "--compact", "--output=compact.txt"]
    fast_ns = try_fast_stateless_argv(argv)
    assert fast_ns is not None
    assert vars(fast_ns) == vars(cli.build_parser().parse_args(argv))
    assert vars(fast_ns) == vars(build_single_stateless_parser("doctor").parse_args(argv))

    rig = _init_rig(tmp_path, "modes_rig", with_traps=False)
    capsys.readouterr()

    json_file = tmp_path / "artifacts" / "doctor.json"
    assert cli.main(["--rig-dir", str(rig), "doctor", "--json", "--output", str(json_file)]) == 0
    assert "Wrote doctor report to" in capsys.readouterr().out
    doc_json = json.loads(json_file.read_text(encoding="utf-8"))
    assert {"status", "state_and_audit", "policy_and_hygiene", "queue_and_leases", "verdict"} <= set(doc_json)

    fp_file = tmp_path / "artifacts" / "fix_preview.json"
    assert cli.main(["--rig-dir", str(rig), "doctor", "--fix-preview", "--json", f"--output={fp_file}"]) == 0
    assert "Wrote doctor report to" in capsys.readouterr().out
    fp_json = json.loads(fp_file.read_text(encoding="utf-8"))
    assert fp_json["read_only"] is True and fp_json["total_fixes"] >= 1

    cmp_file = tmp_path / "artifacts" / "compact.txt"
    assert cli.main(["--rig-dir", str(rig), "doctor", "--compact", "--output", str(cmp_file)]) == 0
    assert "Wrote doctor report to" in capsys.readouterr().out
    cmp_text = cmp_file.read_text(encoding="utf-8").strip()
    assert cmp_text.startswith("DOCTOR [") and "\n" not in cmp_text


def test_doctor_output_rejects_unsafe_paths_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """`doctor --output` fails closed (exit 1, no file written) on `.git`, active rig, `.env*`, and directories."""
    rig = _init_rig(tmp_path, "unsafe_ws")
    ws = rig.parent
    existing_dir = ws / "existing_dir"
    existing_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.chdir(ws)
    capsys.readouterr()

    cases = [
        (".git/x.md", ws / ".git" / "x.md"),
        (str(rig / "doc.md"), rig / "doc.md"),
        (".env.out", ws / ".env.out"),
        (str(existing_dir), existing_dir),
    ]
    for raw_target, check_path in cases:
        rc = cli.main(["--rig-dir", str(rig), "doctor", "--markdown", "--output", raw_target])
        assert rc == 1
        cap = capsys.readouterr()
        assert cap.out == ""
        assert "[ERROR]" in cap.err
        if check_path != existing_dir:
            assert not check_path.exists()
        else:
            assert check_path.is_dir()


def test_doctor_output_guide_sync_and_l1_budget(tmp_path: Path) -> None:
    """`GUIDE_TOPICS['doctor']` documents `--output` and L1 guide stays <= 250 composite tokens."""
    topic = GUIDE_TOPICS["doctor"]
    assert "--output" in topic["flags"]
    assert "stigmerig doctor --markdown --strict --output <file>" in topic["commands"]

    l1 = render_guide(rig_dir=tmp_path / ".stigmerig", tier="L1")
    assert estimate_text_tokens(l1)["estimated_tokens_composite"] <= 250
