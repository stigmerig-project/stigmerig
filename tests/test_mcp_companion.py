"""Hermetic protocol, RBAC, sentinel, and opaque-iframe tests for v0.13.0 MCP App companion."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path

from stigmerig import mcp_companion, mcp_server
from stigmerig.db import StigmeRigDB
from stigmerig.mcp_guard import GuardConfig, load_guard_config

COMPANION_HTML = Path(__file__).resolve().parents[1] / "src" / "stigmerig" / "ui" / "companion" / "companion.html"


def _cfg(root: Path, **kwargs) -> GuardConfig:
    from stigmerig.capabilities import build_canonical_role_presets
    base = dataclasses.replace(load_guard_config(root), allowed_tools=build_canonical_role_presets()['admin'], audit_rbac=False)
    return dataclasses.replace(base, **kwargs) if kwargs else base


def _rpc(cfg: GuardConfig, method: str, params=None, req_id: int = 1) -> dict:
    payload = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    resp = mcp_server.handle_jsonrpc_message(json.dumps(payload), cfg, session_id="test-cmp")
    assert resp is not None
    return resp


def test_initialize_and_resources_contract(tmp_path: Path, monkeypatch) -> None:
    cfg = _cfg(tmp_path)
    init = _rpc(cfg, "initialize", {"protocolVersion": "2025-03-26"})
    assert "resources" in init["result"]["capabilities"]

    listed = _rpc(cfg, "resources/list")
    res_list = listed["result"]["resources"]
    assert len(res_list) == 1
    assert res_list[0]["uri"] == "ui://stigmerig/companion.html"
    assert res_list[0]["mimeType"] == "text/html;profile=mcp-app"

    read_ok = _rpc(cfg, "resources/read", {"uri": "ui://stigmerig/companion.html"})
    content = read_ok["result"]["contents"][0]
    assert content["mimeType"] == "text/html;profile=mcp-app"
    assert "StigmeRig Companion" in content["text"]

    read_bad = _rpc(cfg, "resources/read", {"uri": "ui://stigmerig/unknown.html"})
    assert read_bad["error"]["code"] == -32002

    def _missing() -> str:
        raise FileNotFoundError("Bundled companion.html asset missing")

    monkeypatch.setattr(mcp_server, "load_companion_html", _missing)
    read_missing = _rpc(cfg, "resources/read", {"uri": "ui://stigmerig/companion.html"})
    assert read_missing["error"]["code"] == -32603


def test_companion_tools_and_empty_args_open(tmp_path: Path) -> None:
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    rig.create_task("TSK-C1", "Companion smoke task", tags="security")
    cfg = _cfg(tmp_path)

    tools = _rpc(cfg, "tools/list")["result"]["tools"]
    assert len(tools) == 41
    by_name = {t["name"]: t for t in tools}
    assert by_name["open_stigmerig_companion"]["_meta"]["ui"]["resourceUri"] == "ui://stigmerig/companion.html"
    assert by_name["open_stigmerig_companion"]["_meta"]["com.google.antigravity/ui"]["entrypoints"] == [
        {"type": "aux_pane", "title": "StigmeRig"},
        {"type": "global", "title": "StigmeRig"},
    ]

    opened = _rpc(cfg, "tools/call", {"name": "open_stigmerig_companion", "arguments": {}})
    assert "error" not in opened and not opened["result"]["isError"]
    state = json.loads(opened["result"]["content"][0]["text"])
    assert state["summary"]["total"] == 1

    st_resp = _rpc(cfg, "tools/call", {"name": "companion_state", "arguments": {}})
    assert "error" not in st_resp and not st_resp["result"]["isError"]

    ctx_resp = _rpc(cfg, "tools/call", {"name": "companion_get_context", "arguments": {"task_id": "TSK-C1"}})
    assert "error" not in ctx_resp and not ctx_resp["result"]["isError"]
    assert json.loads(ctx_resp["result"]["content"][0]["text"])["task_id"] == "TSK-C1"

    press_resp = _rpc(cfg, "tools/call", {"name": "companion_press", "arguments": {"scope": "front_page"}})
    assert "error" not in press_resp and not press_resp["result"]["isError"]

    bad_res = _rpc(
        cfg,
        "tools/call",
        {"name": "companion_resolve", "arguments": {"task_id": "TSK-C1", "disposition": "approve_once", "rationale": "x"}},
    )
    assert "error" not in bad_res


def test_companion_rbac_deny_and_sentinel_guard(tmp_path: Path) -> None:
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    denied_cfg = _cfg(tmp_path, denied_tools=frozenset({"companion_state"}), audit_rbac=True)
    deny = _rpc(denied_cfg, "tools/call", {"name": "companion_state", "arguments": {}})
    assert deny["error"]["code"] == -32001

    sent_root = tmp_path / "airgap"
    sent_rig = sent_root / ".stigmerig"
    StigmeRigDB(rig_dir=sent_rig).init_rig(scaffold_icm=False)
    (sent_root / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("airgap", encoding="utf-8")
    sent_cfg = _cfg(sent_root)
    sent_resp = _rpc(sent_cfg, "tools/call", {"name": "companion_state", "arguments": {}})
    assert sent_resp["error"]["code"] == -32001


def test_companion_html_static_invariants() -> None:
    html = COMPANION_HTML.read_text(encoding="utf-8")
    assert "http://" not in html and "https://" not in html
    assert "localStorage" not in html
    for bad in ("inner" + "HTML", "outer" + "HTML", "insertAdjacent" + "HTML"):
        assert bad not in html
    assert mcp_companion.COMPANION_APP_URI == "ui://stigmerig/companion.html"
    assert "p.journals" in html


def test_companion_press_compacts_front_page_journal_and_post(tmp_path: Path) -> None:
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    for eidx in range(20):
        eid = f"EPC-P{eidx:02d}"
        rig.create_task(eid, f"Epic {eidx} with long summary " + ("word " * 10))
        for tidx in range(3):
            rig.create_task(f"TSK-P{eidx:02d}-{tidx}", f"Child task {tidx} " + ("detail " * 15), parent_id=eid)
    cfg = _cfg(tmp_path)

    fp_resp = _rpc(cfg, "tools/call", {"name": "companion_press", "arguments": {"scope": "front_page"}})
    fp_text = fp_resp["result"]["content"][0]["text"]
    assert len(fp_text.encode("utf-8")) < 32768
    fp = json.loads(fp_text)
    assert fp["tier"] == "front_page"
    assert len(fp["journals"]) == 16
    assert fp["truncated_epics"] >= 4
    assert all("posts" not in j and "markdown" not in j for j in fp["journals"])

    first_epic = fp["journals"][0]["epic_id"]
    jr_resp = _rpc(cfg, "tools/call", {"name": "companion_press", "arguments": {"scope": "journal", "id": first_epic}})
    jr = json.loads(jr_resp["result"]["content"][0]["text"])
    assert jr["tier"] == "journal"
    assert len(jr["posts"]) == 3

    first_task = jr["posts"][0]["task_id"]
    pt_resp = _rpc(cfg, "tools/call", {"name": "companion_press", "arguments": {"scope": "post", "id": first_task}})
    pt = json.loads(pt_resp["result"]["content"][0]["text"])
    assert pt["tier"] == "post"
    assert pt["task_id"] == first_task
    assert "title" in pt and "summary" in pt

