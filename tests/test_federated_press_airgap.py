"""Red-first tests for federated Press airgap containment, sentinel guards, and _n_press role gating."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import mcp_inproc, press, safe_io, ui_federation  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402


def _make_link(src: Path, dst: Path, *, is_dir: bool = False) -> None:
    """Create a symlink or Windows junction depending on platform."""
    if os.name == "nt" and is_dir:
        import _winapi

        _winapi.CreateJunction(str(src), str(dst))
    else:
        dst.symlink_to(src, target_is_directory=is_dir)


def _init_rig(root: Path, name: str) -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=root / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    return rig


def test_validate_federate_rig_dir_uses_safe_io_and_guards_sentinels(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """validate_federate_rig_dir delegates sentinel checks to safe_io and enforces sentinel/audit guards."""
    calls: list[Path] = []
    orig_has_sentinel = safe_io.has_sentinel_ancestor

    def _spy_sentinel(path: Path, stop_root: Path | None = None) -> bool:
        calls.append(Path(path))
        return orig_has_sentinel(path, stop_root=stop_root)

    monkeypatch.setattr(safe_io, "has_sentinel_ancestor", _spy_sentinel)
    if hasattr(ui_federation, "has_sentinel_ancestor"):
        monkeypatch.setattr(ui_federation, "has_sentinel_ancestor", _spy_sentinel)

    rig_ok = _init_rig(tmp_path, "safe_repo")
    (rig_ok.rig_dir / "friction.jsonl").write_text("", encoding="utf-8")
    resolved = ui_federation.validate_federate_rig_dir(rig_ok.rig_dir)
    assert resolved == rig_ok.rig_dir.resolve()
    assert calls, "Expected validate_federate_rig_dir to call safe_io.has_sentinel_ancestor"

    # Missing audit.db must be rejected
    rig_no_audit = _init_rig(tmp_path, "no_audit")
    rig_no_audit.audit_db_path.unlink()
    with pytest.raises((FileNotFoundError, PermissionError, ValueError)):
        ui_federation.validate_federate_rig_dir(rig_no_audit.rig_dir)

    # Ancestor sentinel blocks access when allow_sentinel=False
    vault = tmp_path / "vault"
    rig_sent = _init_rig(vault, "inner")
    (vault / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("sentinel\n", encoding="utf-8")
    with pytest.raises(PermissionError):
        ui_federation.validate_federate_rig_dir(rig_sent.rig_dir)

    # primary_rig with sentinel ancestor is also guarded when supplied
    with pytest.raises(PermissionError):
        ui_federation.validate_federate_rig_dir(rig_ok.rig_dir, primary_rig=rig_sent.rig_dir)


def test_validate_federate_rig_dir_guards_artifacts_and_links(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """validate_federate_rig_dir rejects symlinks and junctions on rig_dir and rig artifacts."""
    rig_ok = _init_rig(tmp_path, "safe_repo")
    (rig_ok.rig_dir / "friction.jsonl").write_text("", encoding="utf-8")

    # Symlink / junction on rig_dir itself must be rejected
    target_dir = tmp_path / "ext_target"
    target_dir.mkdir()
    link_rig = tmp_path / "linked_rig"
    _make_link(rig_ok.rig_dir, link_rig, is_dir=True)
    with pytest.raises(PermissionError):
        ui_federation.validate_federate_rig_dir(link_rig)

    for artifact in ("audit.db", "friction.jsonl", "rig.json"):
        rig_bad_art = _init_rig(tmp_path, f"bad_{artifact.replace('.', '_')}")
        art_path = rig_bad_art.rig_dir / artifact
        if art_path.exists():
            art_path.unlink()
        dummy_src = tmp_path / f"src_{artifact}"
        dummy_src.write_text("{}", encoding="utf-8")
        try:
            _make_link(dummy_src, art_path, is_dir=False)
        except OSError:
            monkeypatch.setattr(
                ui_federation,
                "_is_link_or_junction",
                lambda p, _target=art_path: Path(p) == _target,
            )
        with pytest.raises((PermissionError, ValueError)):
            ui_federation.validate_federate_rig_dir(rig_bad_art.rig_dir)
        monkeypatch.undo()


def test_build_front_page_digest_excludes_sentinel_and_personal_by_default() -> None:
    """build_front_page_digest filters out personal and sentinel-tagged tasks by default."""
    tasks = [
        {"id": "EP-PUB", "title": "Public Epic", "status": "working", "tags": "epic"},
        {"id": "TSK-PUB", "parent_id": "EP-PUB", "title": "Public Task", "status": "todo", "tags": ""},
        {"id": "TSK-PERS", "parent_id": "EP-PUB", "title": "Private Task", "status": "todo", "tags": "personal"},
        {"id": "TSK-SENT", "parent_id": "EP-PUB", "title": "Sentinel Task", "status": "todo", "tags": "sentinel"},
    ]
    digest = press.build_front_page_digest(tasks, {}, [], {"audit_chain_ok": True}, repo_id="pub-repo")
    assert digest["headline_counts"]["visible_tasks"] == 2
    rendered = json.dumps(digest)
    assert "TSK-PERS" not in rendered
    assert "TSK-SENT" not in rendered
    assert "TSK-PUB" in rendered


def test_build_federated_press_digest_enforces_non_sentinel_non_personal_filtering() -> None:
    """build_federated_press_digest enforces non-sentinel and non-personal filtering across repos."""
    unfiltered_repo_digest = {
        "schema_version": 1,
        "tier": "front_page",
        "repo_id": "mixed-repo",
        "headline_counts": {"visible_tasks": 3, "epics": 2, "needs_you": 0, "audit_chain_ok": True},
        "policy_status": "PASS",
        "budget_status": "ok",
        "journals": [
            {"epic_id": "EP-1", "title": "Public Epic", "tags": "epic", "counts": {"total": 1, "done": 0}},
            {"epic_id": "EP-PRIV", "title": "Personal Epic", "tags": "epic,personal", "counts": {"total": 1, "done": 0}},
            {"epic_id": "EP-SENT", "title": "Sentinel Epic", "tags": "epic,sentinel", "counts": {"total": 1, "done": 0}},
        ],
    }
    fed = press.build_federated_press_digest([unfiltered_repo_digest], limit=10)
    epic_ids = {ep["epic_id"] for ep in fed["top_epics"]}
    assert "EP-1" in epic_ids
    assert "EP-PRIV" not in epic_ids
    assert "EP-SENT" not in epic_ids


def test_n_press_forwards_federated_rigs_and_gates_allow_personal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_n_press forwards federated/rigs and rejects allow_personal=True unless admin role + explicit flag."""
    rig_a = _init_rig(tmp_path, "repo_a")
    rig_b = _init_rig(tmp_path, "repo_b")
    rig_a.create_task("EP-A", "Epic A", tags="epic")
    rig_b.create_task("EP-B", "Epic B", tags="epic")

    captured_ns: list[Any] = []

    def _fake_press_cmd(ns: Any, _rig: Any) -> int:
        captured_ns.append(ns)
        print(json.dumps({"ok": True, "federated": getattr(ns, "federated", False), "rigs": getattr(ns, "rigs", None)}))
        return 0

    from stigmerig import cli_dispatch

    monkeypatch.setattr(cli_dispatch, "_run_press_command", _fake_press_cmd)

    # 1. Forwarding federated + rigs
    rc, body = mcp_inproc._n_press(
        {"federated": True, "rigs": [str(rig_b.rig_dir)], "format": "json"},
        rig_a,
        rig_a.rig_dir,
        "sess-1",
    )
    assert rc == 0
    assert captured_ns[-1].federated is True
    assert captured_ns[-1].rigs == [str(rig_b.rig_dir)]
    assert json.loads(body)["federated"] is True

    # 2. allow_personal=True rejected for non-admin roles
    for bad_role in (None, "readonly", "builder"):
        with pytest.raises(Exception):
            mcp_inproc._RIG_INPROC_HANDLERS if False else mcp_inproc._NATIVE_INPROC_HANDLERS["stigmerig_press"](
                {"allow_personal": True, "format": "json"},
                rig_a,
                rig_a.rig_dir,
                "sess-2",
                role=bad_role,
            )

    # 3. allow_personal=True permitted only when role == "admin" AND explicit allow_personal flag
    rc_adm, _ = mcp_inproc._NATIVE_INPROC_HANDLERS["stigmerig_press"](
        {"allow_personal": True, "format": "json"},
        rig_a,
        rig_a.rig_dir,
        "sess-3",
        role="admin",
    )
    assert rc_adm == 0
    assert captured_ns[-1].allow_personal is True
