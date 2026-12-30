"""Red-first tests for balanced Layer-2 execution contract scaffolds and Python-Rust claim parity."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from unittest import mock

import pytest

from stigmerig import cli
from stigmerig.db import StigmeRigDB

REPO_ROOT = Path(__file__).resolve().parents[1]
RUST_BIN = REPO_ROOT / "target" / "release" / ("stigmerig-cli.exe" if os.name == "nt" else "stigmerig-cli")


def _init_rig(tmp_path: Path, exec_contract_val="__OMIT__") -> tuple[Path, StigmeRigDB]:
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir, workspace_root=tmp_path)
    rig.init_rig(scaffold_icm=False)
    rig_json = rig_dir / "rig.json"
    if rig_json.exists():
        cfg = json.loads(rig_json.read_text(encoding="utf-8"))
    else:
        from stigmerig.db_templates import DEFAULT_RIG_JSON_TEMPLATE
        cfg = json.loads(DEFAULT_RIG_JSON_TEMPLATE)
    if exec_contract_val != "__OMIT__":
        cfg["execution_contract"] = exec_contract_val
    rig_json.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return rig_dir, rig


def _run_claim_cli(rig_dir: Path, args: list[str], engine: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["STIGMERIG_ENGINE"] = engine
    env.pop("STIGMERIG_ROOT", None)
    if engine == "rust" and RUST_BIN.is_file():
        env["STIGMERIG_BIN"] = str(RUST_BIN)
    return subprocess.run(
        [sys.executable, "-m", "stigmerig", "--rig-dir", str(rig_dir), "task", "claim", *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
        check=False,
    )


def test_default_contract_word_budget_and_shape() -> None:
    from stigmerig.db_templates import (
        LAYER2_EXECUTION_CONTRACT,
        LAYER2_EXECUTION_CONTRACT_TITLE,
        format_execution_contract_block,
    )

    assert len(LAYER2_EXECUTION_CONTRACT) == 2
    assert all(not line.startswith("- ") for line in LAYER2_EXECUTION_CONTRACT)
    json_words = sum(len(line.split()) for line in LAYER2_EXECUTION_CONTRACT)
    assert json_words <= 36
    block = format_execution_contract_block(LAYER2_EXECUTION_CONTRACT)
    assert len(block.splitlines()) == 3
    assert block.startswith(LAYER2_EXECUTION_CONTRACT_TITLE)
    assert len(block.split()) <= 40
    assert not re.search(r"[\U0001F300-\U0001FAFF]", block)


def test_task_scaffolds_embed_override_and_disable(tmp_path: Path) -> None:
    from stigmerig.db_templates import LAYER2_EXECUTION_CONTRACT

    _, rig_default = _init_rig(tmp_path / "def")
    rig_default.create_task("TASK-001", "Default scaffold")
    txt = (tmp_path / "def" / ".stigmerig" / "tasks" / "TASK-001.md").read_text(encoding="utf-8")
    assert "## Execution Contract" in txt
    for line in LAYER2_EXECUTION_CONTRACT:
        assert f"- {line}" in txt

    rig_default.create_task("EPIC-001", "Epic", tags="epic")
    seeded = rig_default.seed_epic_wave(epic_id="EPIC-001", specs=[{"title": "Wave child", "archetype": "diff_synthesizer"}])
    child_id = seeded["tasks"][0]["id"]
    child_txt = (tmp_path / "def" / ".stigmerig" / "tasks" / f"{child_id}.md").read_text(encoding="utf-8")
    assert "## Execution Contract" in child_txt

    _, rig_custom = _init_rig(tmp_path / "cust", ["Line one.", "Line two."])
    rig_custom.create_task("TASK-002", "Custom scaffold")
    cust_txt = (tmp_path / "cust" / ".stigmerig" / "tasks" / "TASK-002.md").read_text(encoding="utf-8")
    assert "- Line one." in cust_txt and "- Line two." in cust_txt

    for label, val in (("false", False), ("empty", [])):
        _, rig_off = _init_rig(tmp_path / label, val)
        rig_off.create_task("TASK-003", "Disabled scaffold")
        off_txt = (tmp_path / label / ".stigmerig" / "tasks" / "TASK-003.md").read_text(encoding="utf-8")
        assert "## Execution Contract" not in off_txt


@pytest.mark.parametrize("bad_val", [123, "nope", ["", "ok"], ["a", "b", "c", "d", "e"], ["x" * 161]])
def test_python_and_rust_reject_invalid_execution_contract(tmp_path: Path, bad_val) -> None:
    rig_dir, rig = _init_rig(tmp_path)
    rig.create_task("TASK-010", "Bad cfg")
    rig_json = rig_dir / "rig.json"
    cfg = json.loads(rig_json.read_text(encoding="utf-8"))
    cfg["execution_contract"] = bad_val
    rig_json.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    with mock.patch.dict(os.environ, {"STIGMERIG_ENGINE": "python"}):
        buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err_buf):
            rc_py = cli.main(["--rig-dir", str(rig_dir), "task", "claim", "--id", "TASK-010", "--agent", "builder-a", "--json"])
        assert rc_py != 0
        assert "execution_contract" in err_buf.getvalue()

    if RUST_BIN.is_file():
        proc_rs = _run_claim_cli(rig_dir, ["--id", "TASK-010", "--agent", "builder-a", "--json"], "rust")
        assert proc_rs.returncode != 0


@pytest.mark.parametrize("engine", ["python", "rust"])
def test_claim_parity_omitted_default_and_custom(tmp_path: Path, engine: str) -> None:
    if engine == "rust" and not RUST_BIN.is_file():
        pytest.skip("Rust release binary not built")

    from stigmerig.db_templates import LAYER2_EXECUTION_CONTRACT

    # Omitted -> no execution_contract emitted
    rig_omit, obj_omit = _init_rig(tmp_path / f"{engine}_omit")
    obj_omit.create_task("TASK-001", "Omit")
    p_omit = _run_claim_cli(rig_omit, ["--id", "TASK-001", "--agent", "builder-a", "--json"], engine)
    assert p_omit.returncode == 0, p_omit.stderr
    assert "execution_contract" not in json.loads(p_omit.stdout)

    # "default" -> 2-string JSON array + 2-line text footer
    rig_def, obj_def = _init_rig(tmp_path / f"{engine}_def", "default")
    obj_def.create_task("TASK-002", "Def")
    obj_def.create_task("TASK-003", "Def next")
    p_def_json = _run_claim_cli(rig_def, ["--id", "TASK-002", "--agent", "builder-a", "--json"], engine)
    assert p_def_json.returncode == 0, p_def_json.stderr
    assert json.loads(p_def_json.stdout)["execution_contract"] == list(LAYER2_EXECUTION_CONTRACT)

    p_def_txt = _run_claim_cli(rig_def, ["--next", "--agent", "builder-a"], engine)
    assert p_def_txt.returncode == 0, p_def_txt.stderr
    for line in LAYER2_EXECUTION_CONTRACT:
        assert f"- {line}" in p_def_txt.stdout

    # Custom list -> identical override
    custom = ["Check tests first.", "Cite paths neutrally."]
    rig_c, obj_c = _init_rig(tmp_path / f"{engine}_cust", custom)
    obj_c.create_task("TASK-004", "Cust")
    p_c = _run_claim_cli(rig_c, ["--id", "TASK-004", "--agent", "builder-a", "--json"], engine)
    assert p_c.returncode == 0, p_c.stderr
    assert json.loads(p_c.stdout)["execution_contract"] == custom

    # true -> same default list
    rig_t, obj_t = _init_rig(tmp_path / f"{engine}_true", True)
    obj_t.create_task("TASK-005", "True")
    p_t = _run_claim_cli(rig_t, ["--id", "TASK-005", "--agent", "builder-a", "--json"], engine)
    assert p_t.returncode == 0, p_t.stderr
    assert json.loads(p_t.stdout)["execution_contract"] == list(LAYER2_EXECUTION_CONTRACT)
