"""Red-first tests for lazy top-level --help startup and Cowan press front_page cap."""

from __future__ import annotations

import json
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402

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


def _extract_commands_from_help(text: str) -> set[str]:
    match = re.search(r"\{([a-z0-9_,-]+)\}", text)
    assert match is not None, f"Missing command list in help output:\n{text}"
    return {tok.strip() for tok in match.group(1).split(",") if tok.strip()}


def _populate_epics(rig_dir: Path, count: int) -> None:
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    for idx in range(1, count + 1):
        eid = f"EPC-C2-{idx:02d}"
        tid = f"TSK-C2-{idx:02d}"
        rig.create_task(eid, f"Epic title {idx:02d}", is_epic=True)
        rig.create_task(tid, f"Task title {idx:02d}", parent_id=eid)


def test_top_level_help_skips_heavy_imports() -> None:
    """`stigmerig --help` exits 0 with Command Tiers and skips heavy module imports."""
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
    assert marker, f"Missing probe marker. stdout={proc.stdout!r} stderr={proc.stderr!r}"
    data = json.loads(marker.split("=", 1)[1])
    assert data["rc"] == 0
    assert "Command Tiers:" in proc.stdout
    for mod, loaded in data["mods"].items():
        assert loaded is False, f"Unexpected eager import on --help: {mod}"


def test_top_level_help_command_parity_with_build_parser() -> None:
    """Fast --help output stays in exact command-set parity with build_parser()."""
    proc = subprocess.run([sys.executable, "-m", "stigmerig", "--help"], capture_output=True, text=True, check=False)
    assert proc.returncode == 0
    fast_cmds = _extract_commands_from_help(proc.stdout)

    parser = cli.build_parser()
    sub_action = next(a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict))
    parser_cmds = set(sub_action.choices.keys())
    assert fast_cmds == parser_cmds


def test_top_level_help_median_wall_clock_under_220ms() -> None:
    """Median wall-clock of 5 cold `python -m stigmerig --help` runs is strictly < 220 ms."""
    timings_ms: list[float] = []
    for _ in range(5):
        t0 = time.perf_counter()
        proc = subprocess.run([sys.executable, "-m", "stigmerig", "--help"], capture_output=True, text=True, check=False)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert proc.returncode == 0
        timings_ms.append(elapsed_ms)
    median_ms = statistics.median(timings_ms)
    assert median_ms < 220.0, f"Median cold --help too slow: {median_ms:.1f} ms ({[round(t, 1) for t in timings_ms]})"


def test_press_front_page_markdown_defaults_to_cowan_4_and_supports_uncapped(tmp_path: Path, capsys) -> None:
    """press --scope front_page --format markdown caps at 4 journals by default; --limit 0 shows all."""
    rig_dir = tmp_path / "press_cowan" / ".stigmerig"
    _populate_epics(rig_dir, count=7)

    rc_def = cli.main(["--rig-dir", str(rig_dir), "press", "--scope", "front_page", "--format", "markdown"])
    out_def = capsys.readouterr().out
    assert rc_def == 0
    assert "+3 more epics" in out_def

    rc_all = cli.main(["--rig-dir", str(rig_dir), "press", "--scope", "front_page", "--format", "markdown", "--limit", "0"])
    out_all = capsys.readouterr().out
    assert rc_all == 0
    assert "more epics" not in out_all
    for idx in range(1, 8):
        assert f"EPC-C2-{idx:02d}" in out_all
