"""Cycle 48 regression tests for lazy CLI dispatch and cold-start import hygiene (CAND-12)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")


def _probe_imports(argv: list[str]) -> tuple[int, str, dict[str, bool]]:
    code = (
        f"import json, sys; sys.path.insert(0, {SRC_DIR!r}); "
        "import stigmerig.cli as cli; "
        f"rc = cli.main({argv!r}); "
        "mods = {m: (m in sys.modules) for m in ("
        "'stigmerig.db', 'stigmerig.traps', 'stigmerig.traps_engine', 'sqlite3', 'argparse'"
        ")}; "
        "print('__IMPORTS__=' + json.dumps({'rc': rc, 'mods': mods}))"
    )
    proc = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, check=False)
    marker = next((ln for ln in proc.stdout.splitlines() if ln.startswith("__IMPORTS__=")), "")
    assert marker, f"Missing marker. stdout={proc.stdout!r} stderr={proc.stderr!r}"
    data = json.loads(marker.split("=", 1)[1])
    out_lines = [ln for ln in proc.stdout.splitlines() if not ln.startswith("__IMPORTS__=")]
    return int(data["rc"]), "\n".join(out_lines), dict(data["mods"])


def test_policy_check_skips_heavy_imports(tmp_path: Path) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    (rig_dir / "rig.json").write_text(json.dumps({"enforce_code_health": True}), encoding="utf-8")

    rc, out, mods = _probe_imports(["--rig-dir", str(rig_dir), "policy", "check", "--json"])
    assert rc == 0
    payload = json.loads(out)
    assert payload["ok"] is True
    assert mods["stigmerig.db"] is False
    assert mods["stigmerig.traps"] is False
    assert mods["stigmerig.traps_engine"] is False
    assert mods["sqlite3"] is False
    assert mods["argparse"] is False


def test_refocus_no_git_skips_db_and_traps_imports(tmp_path: Path) -> None:
    from stigmerig.db import StigmeRigDB

    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig()
    rig.create_task(title="Sample active task", task_id="TSK-LAZY-1")

    rc, out, mods = _probe_imports(["--rig-dir", str(rig_dir), "refocus", "--no-git", "--json"])
    assert rc == 0
    payload = json.loads(out)
    assert payload["counts"]["total_active"] >= 1
    assert mods["stigmerig.db"] is False
    assert mods["stigmerig.traps"] is False
    assert mods["stigmerig.traps_engine"] is False
    assert mods["argparse"] is False


def test_doctor_compact_skips_db_and_traps_engine(tmp_path: Path) -> None:
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir()
    (rig_dir / "rig.json").write_text(json.dumps({"enforce_code_health": True}), encoding="utf-8")

    rc, out, mods = _probe_imports(["--rig-dir", str(rig_dir), "doctor", "--compact"])
    assert rc in (0, 1)
    assert out.strip()
    assert mods["stigmerig.db"] is False
    assert mods["stigmerig.traps_engine"] is False
    assert mods["argparse"] is False
