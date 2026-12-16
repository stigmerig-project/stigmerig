"""Unit tests for --compact single-line JSON output on task list, task done, and gate."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sys
from typing import List

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.cli import build_parser, main  # noqa: E402
from stigmerig.cli_dispatch import try_fast_stateless_argv  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.gate import run_gate_command  # noqa: E402


def _run_cli(argv: List[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


def test_task_list_and_task_done_compact_json(tmp_path: Path) -> None:
    """task list --json --compact and task done --compact emit single-line JSON."""
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir)
    rig.init_rig(scaffold_icm=False)
    rig.create_task("TSK-1", "Compact test")
    assert rig.claim_task("TSK-1", "builder-a")

    with pytest.raises(ValueError, match="--compact requires --json"):
        parser = build_parser()
        args = parser.parse_args(["--rig-dir", str(rig_dir), "task", "list", "--compact"])
        from stigmerig.cli_dispatch import _run_task_create_or_read

        _run_task_create_or_read(args, rig)

    rc_list, out_list = _run_cli(["--rig-dir", str(rig_dir), "task", "list", "--json", "--compact"])
    assert rc_list == 0
    assert len(out_list.strip().splitlines()) == 1
    assert json.loads(out_list.strip())[0]["id"] == "TSK-1"

    rc_done, out_done = _run_cli(
        ["--rig-dir", str(rig_dir), "task", "done", "--id", "TSK-1", "--agent", "builder-a", "--verifier", "verifier-b", "--compact"]
    )
    assert rc_done == 0
    assert len(out_done.strip().splitlines()) == 1
    assert json.loads(out_done.strip())["ok"] is True


def test_gate_compact_json_parser_and_fast_path(tmp_path: Path) -> None:
    """gate --json --compact works via fast path and argparse; --compact alone fails cleanly."""
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir)
    rig.init_rig(scaffold_icm=False)

    fast_ns = try_fast_stateless_argv(["--rig-dir", str(rig_dir), "gate", "--changed", "--json", "--compact"])
    assert fast_ns is not None
    assert fast_ns.compact is True

    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = run_gate_command(fast_ns, rig_dir)
    assert rc == 0
    assert len(buf.getvalue().strip().splitlines()) == 1
    assert json.loads(buf.getvalue().strip())["ok"] is True

    parser = build_parser()
    bad_args = parser.parse_args(["--rig-dir", str(rig_dir), "gate", "--changed", "--compact"])
    with pytest.raises(ValueError, match="--compact requires --json"):
        run_gate_command(bad_args, rig_dir)
