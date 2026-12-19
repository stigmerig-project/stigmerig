"""Regression tests covering empirical Wave 13-15 upstream StigmeRig lessons."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from stigmerig.traps_engine import audit_content_for_traps, register_trap
from stigmerig.traps_packs import OPT_IN_TRAP_PACKS


def _run_cli(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run stigmerig CLI in-process with cwd switched cleanly and stdout/stderr captured."""
    import contextlib
    import io
    import os
    from stigmerig.cli import main as cli_main

    out_buf, err_buf = io.StringIO(), io.StringIO()
    prev_cwd = os.getcwd()
    try:
        os.chdir(cwd)
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            try:
                rc = int(cli_main(list(args)))
            except SystemExit as exc:
                rc = int(exc.code) if isinstance(exc.code, int) else 1
    finally:
        os.chdir(prev_cwd)
    return subprocess.CompletedProcess(
        args=[sys.executable, "-m", "stigmerig", *args],
        returncode=rc,
        stdout=out_buf.getvalue(),
        stderr=err_buf.getvalue(),
    )


def test_trap_app_004_covers_outer_html() -> None:
    appsec = OPT_IN_TRAP_PACKS["appsec"]
    trap_004 = next(t for t in appsec if t["trap_id"] == "TRAP-APP-004")

    hits = audit_content_for_traps(
        "el.outerHTML = userMarkup;\nel.innerHTML = x;",
        [trap_004],
        file_path="src/ui.ts",
    )
    assert len(hits) == 2
    assert all(h["trap_id"] == "TRAP-APP-004" for h in hits)

    safe_hits = audit_content_for_traps(
        "el.textContent = userMarkup;",
        [trap_004],
        file_path="src/ui.ts",
    )
    assert safe_hits == []


def test_ignore_comments_masks_comments_and_preserves_strings_and_lines() -> None:
    trap_ts = {
        "trap_id": "TRAP-NO-WINDOW",
        "title": "No window access",
        "domain": "arch",
        "status": "promoted",
        "trigger_pattern": r"\bwindow\.",
        "forbidden_claim_or_action": "Do not access window in pure domain.",
        "remediation": "Pass window adapter through a port interface instead.",
        "ignore_comments": True,
    }
    ts_code = "\n".join([
        "// pure module avoids window.location",
        "/* block comment mentioning window.navigator */",
        'const url = "https://example.com//window.path";',
        'const note = "literal // still says window.fake";',
        "export const realHit = window.innerWidth;",
    ])
    hits = audit_content_for_traps(ts_code, [trap_ts], file_path="domain/math.ts")
    assert [h["line"] for h in hits] == [3, 4, 5]

    trap_py = {
        "trap_id": "TRAP-NO-EVAL",
        "title": "No eval",
        "domain": "security",
        "status": "promoted",
        "trigger_pattern": r"\beval\(",
        "forbidden_claim_or_action": "Do not call eval(",
        "remediation": "Use ast.literal_eval instead of bare eval().",
        "ignore_comments": True,
    }
    py_code = "\n".join([
        "# do not call eval( here",
        'msg = "# not a comment eval("',
        "x = eval('1')",
    ])
    py_hits = audit_content_for_traps(py_code, [trap_py], file_path="mod/helper.py")
    assert [h["line"] for h in py_hits] == [2, 3]


def test_register_trap_ignore_comments_and_duplicate_matches(tmp_path: Path) -> None:
    rig = tmp_path / ".stigmerig"
    rig.mkdir()
    reg_path = rig / "traps.json"

    proc_init = _run_cli(tmp_path, "--rig-dir", str(rig), "init")
    assert proc_init.returncode == 0, proc_init.stderr

    rig_cfg = json.loads((rig / "rig.json").read_text(encoding="utf-8"))
    assert rig_cfg.get("enforce_code_health") is True

    app004 = next(t for t in OPT_IN_TRAP_PACKS["appsec"] if t["trap_id"] == "TRAP-APP-004")
    register_trap(
        domain="appsec-hygiene",
        title=app004["title"],
        pattern=app004["trigger_pattern"],
        forbidden=app004["forbidden_claim_or_action"],
        source_trace="pack:appsec",
        pos_fixture="el.innerHTML = userInput;",
        neg_fixture="el.textContent = userInput;",
        remediation=app004["remediation"],
        status="promoted",
        trap_id="TRAP-APP-004",
        registry_path=reg_path,
        enforce_prescriptive_remediation=True,
    )

    proc_reg = _run_cli(
        tmp_path,
        "--rig-dir",
        str(rig),
        "traps",
        "register",
        "--domain",
        "ui-security",
        "--title",
        "Duplicate DOM Sink",
        "--pattern",
        r"\.outerHTML\s*=",
        "--source-trace",
        "w14:retro",
        "--positive-fixture",
        "el.outerHTML = x;",
        "--negative-fixture",
        "el.textContent = x;",
        "--remediation",
        "Use textContent instead of outerHTML assignment.",
        "--ignore-comments",
    )
    assert proc_reg.returncode == 0, proc_reg.stderr
    assert "TRAP-APP-004" in proc_reg.stderr
    payload = json.loads(proc_reg.stdout)
    assert payload.get("ignore_comments") is True
    dup_ids = [d["id"] for d in payload.get("duplicate_matches", [])]
    assert "TRAP-APP-004" in dup_ids


def test_subrig_relative_root_fallback_for_health_and_traps(tmp_path: Path) -> None:
    sub = tmp_path / "SubRepo"
    src = sub / "app"
    src.mkdir(parents=True)
    (src / "clean.py").write_text("def add_one(x: int) -> int:\n    return x + 1\n", encoding="utf-8")

    rig = sub / ".stigmerig"
    proc_init = _run_cli(tmp_path, "--rig-dir", str(rig), "init")
    assert proc_init.returncode == 0, proc_init.stderr

    proc_health = _run_cli(
        tmp_path,
        "--rig-dir",
        str(rig),
        "health",
        "scan",
        "--root",
        "app",
        "--json",
    )
    assert proc_health.returncode == 0, proc_health.stderr
    health_data = json.loads(proc_health.stdout)
    assert health_data["ok"] is True
    assert health_data["units_checked"] == 1

    proc_topo = _run_cli(
        tmp_path,
        "--rig-dir",
        str(rig),
        "health",
        "topology",
        "--root",
        "app",
        "--fail-on-cycles",
    )
    assert proc_topo.returncode == 0, proc_topo.stderr

    proc_traps = _run_cli(
        tmp_path,
        "--rig-dir",
        str(rig),
        "traps",
        "scan",
        "app",
        "--json",
    )
    assert proc_traps.returncode == 0, proc_traps.stderr
    traps_data = json.loads(proc_traps.stdout)
    assert traps_data["ok"] is True
    assert traps_data["scanned_files"] == 1
