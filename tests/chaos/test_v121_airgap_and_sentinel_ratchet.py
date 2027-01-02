"""Red Layer A dual-engine chaos ratchet tests for AIRGAP-01 and SENTINEL-01 (v1.2.1)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from stigmerig.ui_actions import build_needs_you_queue, build_review_card

from .harness import assert_no_traceback, init_git_rig, run_rig_cli, send_mcp_rpc

ENGINES = ("rust", "python")
PERSONAL_TITLE = "Private diary secret"
REDACTED = "[REDACTED_SENTINEL_PATH]"


def _seed_airgap_tasks(rig_dir: Path) -> None:
    """Create one personal task (high priority) and one public task."""
    pers = run_rig_cli(
        rig_dir,
        [
            "task",
            "create",
            "--id",
            "TSK-PERS-01",
            "--title",
            PERSONAL_TITLE,
            "--tags",
            "personal",
            "--priority",
            "10",
        ],
    )
    assert pers.returncode == 0, f"{pers.stdout}\n{pers.stderr}"
    pub = run_rig_cli(
        rig_dir,
        [
            "task",
            "create",
            "--id",
            "TSK-PUB-01",
            "--title",
            "Public sprint task",
            "--priority",
            "100",
        ],
    )
    assert pub.returncode == 0, f"{pub.stdout}\n{pub.stderr}"


def _seed_sentinel_tree(repo: Path) -> None:
    """Create synthetic sentinel directory with marker, sibling, and nested files."""
    sdir = repo / "synth_sentinel"
    (sdir / "nested").mkdir(parents=True, exist_ok=True)
    (sdir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("# Sentinel\n", encoding="utf-8")
    (sdir / "secret_note.txt").write_text("sibling secret\n", encoding="utf-8")
    (sdir / "nested" / "leak.txt").write_text("nested secret\n", encoding="utf-8")


def _mark_task_working(rig_dir: Path, task_id: str, agent: str) -> None:
    """Mark a task as working in queue.db without relying on CLI claim flags."""
    conn = sqlite3.connect(str(rig_dir / "queue.db"), timeout=5.0)
    try:
        conn.execute(
            "UPDATE tasks SET status = 'working', claimed_by = ? WHERE id = ?",
            (agent, task_id),
        )
        conn.commit()
    finally:
        conn.close()


def _mcp_tool_call(
    rig_dir: Path,
    tool_name: str,
    arguments: dict[str, Any],
    engine: str,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Invoke a single stdio MCP tool call after initialize."""
    resps = send_mcp_rpc(
        rig_dir,
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "ratchet", "version": "1.0"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            },
        ],
        env_overrides={"STIGMERIG_ENGINE": engine, **(extra_env or {})},
    )
    by_id = {r.get("id"): r for r in resps}
    assert 2 in by_id, f"Missing MCP response for {tool_name}: {resps}"
    return by_id[2]


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_airgap01_cli_task_list_get_and_claim_exclude_personal(
    tmp_path: Path, engine: str
) -> None:
    """AIRGAP-01: task list, task get, and task claim --next exclude personal tasks."""
    _, rig_dir = init_git_rig(tmp_path)
    _seed_airgap_tasks(rig_dir)
    env = {"STIGMERIG_ENGINE": engine}

    lst = run_rig_cli(rig_dir, ["task", "list", "--json"], env_overrides=env)
    assert lst.returncode == 0
    assert_no_traceback(lst)
    assert "TSK-PERS-01" not in lst.stdout
    assert PERSONAL_TITLE not in lst.stdout
    assert "TSK-PUB-01" in lst.stdout

    get_res = run_rig_cli(
        rig_dir, ["task", "get", "--id", "TSK-PERS-01", "--json"], env_overrides=env
    )
    assert_no_traceback(get_res)
    assert get_res.returncode != 0
    assert PERSONAL_TITLE not in get_res.stdout
    assert PERSONAL_TITLE not in get_res.stderr

    claim = run_rig_cli(
        rig_dir, ["task", "claim", "--next", "--agent", "ag", "--json"], env_overrides=env
    )
    assert_no_traceback(claim)
    assert claim.returncode == 0
    assert "TSK-PERS-01" not in claim.stdout
    assert "TSK-PUB-01" in claim.stdout


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_airgap01_claim_next_alone_skips_personal(tmp_path: Path, engine: str) -> None:
    """AIRGAP-01: task claim --next returns no claim when only personal task exists."""
    _, rig_dir = init_git_rig(tmp_path)
    res = run_rig_cli(
        rig_dir,
        ["task", "create", "--id", "TSK-PERS-ONLY", "--title", PERSONAL_TITLE, "--tags", "personal"],
    )
    assert res.returncode == 0
    claim = run_rig_cli(
        rig_dir,
        ["task", "claim", "--next", "--agent", "ag", "--json"],
        env_overrides={"STIGMERIG_ENGINE": engine},
    )
    assert_no_traceback(claim)
    assert "TSK-PERS-ONLY" not in claim.stdout
    assert PERSONAL_TITLE not in claim.stdout


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_airgap01_refocus_excludes_personal(tmp_path: Path, engine: str) -> None:
    """AIRGAP-01: queue-mode refocus and refocus --task exclude personal tasks."""
    repo, rig_dir = init_git_rig(tmp_path)
    _seed_airgap_tasks(rig_dir)
    _mark_task_working(rig_dir, "TSK-PERS-01", "ag")
    env = {"STIGMERIG_ENGINE": engine}

    q_ref = run_rig_cli(
        rig_dir, ["refocus", "--no-git", "--json"], env_overrides=env, cwd=repo
    )
    assert q_ref.returncode == 0
    assert_no_traceback(q_ref)
    assert isinstance(q_ref.json_payload, dict)
    active_ids = [str(t.get("id")) for t in q_ref.json_payload.get("active_tasks", [])]
    assert "TSK-PERS-01" not in active_ids
    assert PERSONAL_TITLE not in q_ref.stdout

    t_ref = run_rig_cli(
        rig_dir, ["refocus", "--task", "TSK-PERS-01", "--json"], env_overrides=env, cwd=repo
    )
    assert_no_traceback(t_ref)
    assert t_ref.returncode != 0
    assert PERSONAL_TITLE not in t_ref.stdout
    assert PERSONAL_TITLE not in t_ref.stderr


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_airgap01_mcp_excludes_personal_uniform_not_found(
    tmp_path: Path, engine: str
) -> None:
    """AIRGAP-01: MCP list excludes personal; get matches nonexistent ID shape."""
    _, rig_dir = init_git_rig(tmp_path)
    _seed_airgap_tasks(rig_dir)

    mcp_env = {"STIGMERIG_MCP_ROLE": "readonly"}
    lst = _mcp_tool_call(rig_dir, "stigmerig_task_list", {}, engine, extra_env=mcp_env)
    lst_text = json.dumps(lst)
    assert "TSK-PERS-01" not in lst_text
    assert PERSONAL_TITLE not in lst_text
    assert "TSK-PUB-01" in lst_text

    pers_get = _mcp_tool_call(
        rig_dir, "stigmerig_task_get", {"id": "TSK-PERS-01"}, engine, extra_env=mcp_env
    )
    miss_get = _mcp_tool_call(
        rig_dir,
        "stigmerig_task_get",
        {"id": "TSK-DOES-NOT-EXIST"},
        engine,
        extra_env=mcp_env,
    )
    assert "-32001" not in json.dumps(pers_get)
    assert PERSONAL_TITLE not in json.dumps(pers_get)

    pers_res = pers_get.get("result", {})
    miss_res = miss_get.get("result", {})
    assert bool(pers_res.get("isError")) is True
    assert bool(miss_res.get("isError")) is True
    pers_txt = json.dumps(pers_res.get("content", [])).replace("TSK-PERS-01", "<ID>")
    miss_txt = json.dumps(miss_res.get("content", [])).replace("TSK-DOES-NOT-EXIST", "<ID>")
    assert pers_txt == miss_txt


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_sentinel01_refocus_redacts_ancestor_paths(tmp_path: Path, engine: str) -> None:
    """SENTINEL-01: refocus --task and queue refocus redact marker, sibling, nested."""
    repo, rig_dir = init_git_rig(tmp_path)
    _seed_sentinel_tree(repo)
    env = {"STIGMERIG_ENGINE": engine}
    paths = [
        "synth_sentinel/DO_NOT_READ_UNLESS_REQUESTED.md",
        "synth_sentinel/secret_note.txt",
        "synth_sentinel/nested/leak.txt",
    ]
    assert run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-SEN-01", "--title", "Sentinel"]).returncode == 0
    claim = run_rig_cli(
        rig_dir,
        ["task", "claim", "--id", "TSK-SEN-01", "--agent", "ag", *[arg for p in paths for arg in ("--paths", p)]],
        env_overrides=env,
    )
    assert claim.returncode == 0

    t_ref = run_rig_cli(
        rig_dir, ["refocus", "--task", "TSK-SEN-01", "--json"], env_overrides=env, cwd=repo
    )
    assert t_ref.returncode == 0
    assert_no_traceback(t_ref)
    for token in ("synth_sentinel", "secret_note.txt", "leak.txt"):
        assert token not in t_ref.stdout
    assert REDACTED in t_ref.stdout

    q_ref = run_rig_cli(rig_dir, ["refocus", "--json"], env_overrides=env, cwd=repo)
    assert q_ref.returncode == 0
    assert_no_traceback(q_ref)
    assert isinstance(q_ref.json_payload, dict)
    mod_files = json.dumps(q_ref.json_payload.get("modified_files", []))
    for token in ("synth_sentinel", "secret_note.txt", "leak.txt"):
        assert token not in mod_files


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_sentinel01_review_ui_and_evidence_containment(
    tmp_path: Path, engine: str
) -> None:
    """SENTINEL-01: task review, ui_actions, and task done --evidence block sentinel leaks."""
    repo, rig_dir = init_git_rig(tmp_path)
    _seed_sentinel_tree(repo)
    env = {"STIGMERIG_ENGINE": engine}
    assert run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-SEN-02", "--title", "Review leak"]).returncode == 0
    assert run_rig_cli(rig_dir, ["task", "claim", "--id", "TSK-SEN-02", "--agent", "ag"]).returncode == 0

    ev_res = run_rig_cli(
        rig_dir,
        [
            "task",
            "done",
            "--id",
            "TSK-SEN-02",
            "--agent",
            "ag",
            "--verifier",
            "ver",
            "--evidence",
            "synth_sentinel/secret_note.txt",
        ],
        env_overrides=env,
        cwd=repo,
    )
    assert_no_traceback(ev_res)
    assert ev_res.returncode != 0

    rev = run_rig_cli(
        rig_dir,
        [
            "task",
            "review",
            "--id",
            "TSK-SEN-02",
            "--agent",
            "ag",
            "--summary",
            "Edited synth_sentinel/secret_note.txt",
            "--json",
        ],
        env_overrides=env,
        cwd=repo,
    )
    assert rev.returncode == 0
    assert_no_traceback(rev)
    assert "synth_sentinel" not in rev.stdout
    assert "secret_note.txt" not in rev.stdout


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_sentinel01_ui_actions_redact_sentinel_paths(
    tmp_path: Path, engine: str
) -> None:
    """SENTINEL-01: ui_actions.build_needs_you_queue and build_review_card redact sentinel."""
    repo, rig_dir = init_git_rig(tmp_path)
    _seed_sentinel_tree(repo)
    env = {"STIGMERIG_ENGINE": engine}
    assert run_rig_cli(rig_dir, ["task", "create", "--id", "TSK-UI-01", "--title", "UI sentinel"]).returncode == 0
    assert run_rig_cli(rig_dir, ["task", "claim", "--id", "TSK-UI-01", "--agent", "ag"]).returncode == 0
    assert (
        run_rig_cli(
            rig_dir,
            [
                "task",
                "review",
                "--id",
                "TSK-UI-01",
                "--agent",
                "ag",
                "--summary",
                "Touched synth_sentinel/secret_note.txt",
            ],
            env_overrides=env,
            cwd=repo,
        ).returncode
        == 0
    )

    conn = sqlite3.connect(str(rig_dir / "queue.db"), timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        rc, card = build_review_card(conn, rig_dir, "TSK-UI-01")
        assert rc == 200
        queue = build_needs_you_queue(conn, rig_dir)
    finally:
        conn.close()
    for blob in (json.dumps(card), json.dumps(queue)):
        assert "synth_sentinel" not in blob
        assert "secret_note.txt" not in blob


@pytest.mark.chaos
@pytest.mark.sqlite
@pytest.mark.parametrize("engine", ENGINES)
def test_secrets_scan_prunes_sentinel_and_emits_dict_warning(
    tmp_path: Path, engine: str
) -> None:
    """SENTINEL-01/SCHEMA-01: secrets scan --paths . prunes sentinel; explicit emits dict warning."""
    repo, rig_dir = init_git_rig(tmp_path)
    _seed_sentinel_tree(repo)
    src_dir = repo / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "app.py").write_text('NOTE = "safe test fixture"\n', encoding="utf-8")
    env = {"STIGMERIG_ENGINE": engine}

    dot_scan = run_rig_cli(
        rig_dir, ["secrets", "scan", "--paths", ".", "--json"], env_overrides=env, cwd=repo
    )
    assert dot_scan.returncode == 0, f"{dot_scan.stdout}\n{dot_scan.stderr}"
    assert_no_traceback(dot_scan)
    assert isinstance(dot_scan.json_payload, dict)
    assert int(dot_scan.json_payload.get("scanned_files", 0)) >= 1
    assert "synth_sentinel" not in dot_scan.stdout
    assert "secret_note.txt" not in dot_scan.stdout

    exp_scan = run_rig_cli(
        rig_dir,
        ["secrets", "scan", "--paths", "synth_sentinel/secret_note.txt", "--json"],
        env_overrides=env,
        cwd=repo,
    )
    assert_no_traceback(exp_scan)
    assert isinstance(exp_scan.json_payload, dict)
    warnings = exp_scan.json_payload.get("warnings", [])
    assert isinstance(warnings, list) and len(warnings) >= 1
    first = warnings[0]
    assert isinstance(first, dict)
    assert {"type", "path", "message"}.issubset(first.keys())
    assert first.get("path") == REDACTED
    assert "synth_sentinel" not in exp_scan.stdout
    assert "secret_note.txt" not in exp_scan.stdout
