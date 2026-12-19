"""Hermetic unit tests for Cycle 23 Track B: `stigmerig telemetry rbac --strict [--json]`."""

from __future__ import annotations

import argparse
from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import sys
from typing import Any, Dict, List

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.cli import _run_telemetry_cli, main  # noqa: E402
from stigmerig.db import StigmeRigDB, estimate_text_tokens  # noqa: E402
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402
from stigmerig.telemetry import TelemetryExporter, summarize_mcp_rbac_dir  # noqa: E402
from stigmerig.ui_actions import build_governance_bundle  # noqa: E402

_EXPECTED_9_KEYS = frozenset(
    {
        "enabled",
        "allow",
        "deny",
        "total",
        "deny_rate",
        "top_denied_tools",
        "top_denied_roles",
        "top_deny_reasons",
        "updated_at",
    }
)


def _run_cli(argv: List[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


def _write_rbac_rig(
    rig_dir: Path,
    *,
    cfg: Dict[str, Any] | None = None,
    stats: Any = None,
    raw_stats: str | None = None,
) -> Path:
    rig_dir.mkdir(parents=True, exist_ok=True)
    if cfg is not None:
        (rig_dir / "rig.json").write_text(json.dumps(cfg), encoding="utf-8")
    if raw_stats is not None:
        (rig_dir / "mcp_rbac_stats.json").write_text(raw_stats, encoding="utf-8")
    elif stats is not None:
        (rig_dir / "mcp_rbac_stats.json").write_text(json.dumps(stats), encoding="utf-8")
    return rig_dir


def _snapshot_tree(root: Path) -> Dict[str, tuple[int, str]]:
    snap: Dict[str, tuple[int, str]] = {}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_dir():
            snap[rel + "/"] = (-1, "")
        else:
            raw = path.read_bytes()
            snap[rel] = (len(raw), hashlib.sha256(raw).hexdigest())
    return snap


def test_default_omission_parity_without_strict(tmp_path: Path) -> None:
    """Omitting --strict exits 0 and emits exact 9-key JSON without 'strict' across states."""
    uninit = tmp_path / "uninit" / ".stigmerig"
    zero_dir = _write_rbac_rig(
        tmp_path / "zero" / ".stigmerig",
        cfg={"mcp": {"audit_rbac": True}},
        stats={"schema_version": 1, "allow": 4, "deny": 0},
    )
    deny_dir = _write_rbac_rig(
        tmp_path / "deny" / ".stigmerig",
        cfg={"mcp": {"audit_rbac": True}},
        stats={
            "schema_version": 1,
            "allow": 3,
            "deny": 2,
            "by_tool": {"stigmerig_task_done": {"allow": 0, "deny": 2}},
            "by_role": {"reader": {"allow": 3, "deny": 2}},
            "by_reason": {"allowed": 3, "role_not_permitted": 2},
        },
    )
    corrupt_dir = _write_rbac_rig(
        tmp_path / "corrupt" / ".stigmerig",
        cfg={"mcp": {"audit_rbac": True}},
        raw_stats="{broken-json",
    )

    for rig_dir, exp_deny in ((uninit, 0), (zero_dir, 0), (deny_dir, 2), (corrupt_dir, 0)):
        rc_txt, out_txt, err_txt = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "rbac"])
        rc_json, out_json, err_json = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "rbac", "--json"])
        payload = json.loads(out_json)
        assert rc_txt == 0 and err_txt == "" and f"deny={exp_deny}" in out_txt
        assert rc_json == 0 and err_json == ""
        assert set(payload.keys()) == _EXPECTED_9_KEYS
        assert "strict" not in payload
        assert payload["deny"] == exp_deny
        assert set(summarize_mcp_rbac_dir(rig_dir).keys()) == _EXPECTED_9_KEYS


def test_strict_with_zero_deny_exits_zero(tmp_path: Path) -> None:
    """--strict exits 0 with strict=True on uninitialized, clean allow>0, and corrupt stats."""
    uninit = tmp_path / "uninit" / ".stigmerig"
    clean = _write_rbac_rig(
        tmp_path / "clean" / ".stigmerig",
        cfg={"mcp": {"audit_rbac": True}},
        stats={"schema_version": 1, "allow": 6, "deny": 0, "by_reason": {"allowed": 6}},
    )
    corrupt = _write_rbac_rig(
        tmp_path / "corrupt" / ".stigmerig",
        cfg={"mcp": {"audit_rbac": True}},
        raw_stats="{not-json",
    )

    for rig_dir, exp_enabled, exp_allow in ((uninit, False, 0), (clean, True, 6), (corrupt, True, 0)):
        rc_txt, out_txt, err_txt = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "rbac", "--strict"])
        rc_json, out_json, err_json = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "rbac", "--strict", "--json"])
        payload = json.loads(out_json)
        assert rc_txt == 0 and err_txt == "" and f"allow={exp_allow} deny=0" in out_txt
        assert rc_json == 0 and err_json == ""
        assert payload["strict"] is True
        assert payload["enabled"] is exp_enabled
        assert payload["allow"] == exp_allow
        assert payload["deny"] == 0
        assert set(payload.keys()) == (_EXPECTED_9_KEYS | {"strict"})


@pytest.mark.parametrize("audit_rbac", [True, False])
def test_strict_with_nonzero_deny_exits_one_stateless(tmp_path: Path, audit_rbac: bool) -> None:
    """--strict exits 1 in text and JSON when deny > 0, stateless and even when audit_rbac=False."""
    rig_dir = _write_rbac_rig(
        tmp_path / ".stigmerig",
        cfg={"mcp": {"audit_rbac": audit_rbac}},
        stats={
            "schema_version": 1,
            "allow": 4,
            "deny": 2,
            "by_tool": {"stigmerig_task_done": {"allow": 0, "deny": 2}},
            "by_role": {"reader": {"allow": 4, "deny": 2}},
            "by_reason": {"allowed": 4, "role_not_permitted": 2},
        },
    )
    assert not (rig_dir / "queue.db").exists()
    assert not (rig_dir / "audit.db").exists()

    rc_txt, out_txt, err_txt = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "rbac", "--strict"])
    rc_json, out_json, err_json = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "rbac", "--strict", "--json"])
    payload = json.loads(out_json)

    assert rc_txt == 1 and err_txt == ""
    assert "allow=4 deny=2 total=6" in out_txt
    assert rc_json == 1 and err_json == ""
    assert payload["strict"] is True
    assert payload["enabled"] is audit_rbac
    assert payload["deny"] == 2
    assert payload["top_denied_tools"] == [{"name": "stigmerig_task_done", "deny": 2}]
    assert not (rig_dir / "queue.db").exists()
    assert not (rig_dir / "audit.db").exists()


@pytest.mark.parametrize("bad_deny", [True, -5])
def test_strict_sanitizes_bool_and_negative_deny_to_zero(tmp_path: Path, bad_deny: Any) -> None:
    """Bool or negative deny values clamp to 0 so --strict exits 0."""
    rig_dir = _write_rbac_rig(
        tmp_path / ".stigmerig",
        cfg={"mcp": {"audit_rbac": True}},
        stats={"schema_version": 1, "allow": 3, "deny": bad_deny},
    )
    rc_txt, out_txt, _ = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "rbac", "--strict"])
    rc_json, out_json, _ = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "rbac", "--strict", "--json"])
    payload = json.loads(out_json)

    assert rc_txt == 0 and "allow=3 deny=0" in out_txt
    assert rc_json == 0
    assert payload["deny"] == 0
    assert payload["total"] == 3
    assert payload["strict"] is True


def test_strict_zero_disk_writes_and_zero_secret_echo(tmp_path: Path) -> None:
    """--strict performs zero disk writes and never echoes concatenated canary secrets."""
    canary = "sk-" + "test-" + "rbac-" + "canary-9481"
    rig_dir = _write_rbac_rig(
        tmp_path / "pop" / ".stigmerig",
        cfg={"mcp": {"audit_rbac": True, "secret_note": canary, "roles": {canary: ["stigmerig_guide"]}}},
        stats={
            "schema_version": 1,
            "allow": 2,
            "deny": 1,
            "secret_debug": canary,
            "by_tool": {
                "stigmerig_guide": {"allow": 2, "deny": 0, "secret_arg": canary},
                "stigmerig_task_done": {"allow": 0, "deny": 1, "secret_arg": canary},
            },
            "by_role": {"reader": {"allow": 2, "deny": 1}},
            "by_reason": {"allowed": 2, "role_not_permitted": 1},
        },
    )
    uninit = tmp_path / "uninit" / ".stigmerig"

    before = _snapshot_tree(tmp_path)
    for argv in (
        ["--rig-dir", str(rig_dir), "telemetry", "rbac", "--strict"],
        ["--rig-dir", str(rig_dir), "telemetry", "rbac", "--strict", "--json"],
        ["--rig-dir", str(uninit), "telemetry", "rbac", "--strict", "--json"],
    ):
        rc, out, err = _run_cli(argv)
        assert rc in (0, 1)
        assert err == ""
        assert canary not in out
        assert canary not in err
    after = _snapshot_tree(tmp_path)
    assert after == before
    assert not uninit.exists()


def test_non_leakage_into_sibling_callers(tmp_path: Path) -> None:
    """export_metrics_json()['mcp_rbac'] and build_governance_bundle()['rbac'] omit 'strict'."""
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    _write_rbac_rig(
        rig_dir,
        cfg={"mcp": {"audit_rbac": True}},
        stats={
            "schema_version": 1,
            "allow": 5,
            "deny": 2,
            "by_tool": {"stigmerig_task_done": {"allow": 0, "deny": 2}},
            "by_role": {"reader": {"allow": 5, "deny": 2}},
            "by_reason": {"allowed": 5, "role_not_permitted": 2},
        },
    )
    exporter = TelemetryExporter(rig)
    assert exporter.summarize_mcp_rbac(strict=True)["strict"] is True
    assert "strict" not in exporter.summarize_mcp_rbac()

    metrics_rbac = exporter.export_metrics_json()["mcp_rbac"]
    bundle_rbac = build_governance_bundle(rig_dir)["rbac"]
    assert metrics_rbac["deny"] == 2
    assert bundle_rbac["deny"] == 2
    assert "strict" not in metrics_rbac
    assert "strict" not in bundle_rbac


def test_direct_run_telemetry_cli_zero_arg_and_kwarg_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """_run_telemetry_cli omits strict kwarg when strict=False and passes strict=True when enabled."""
    rig = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    sample = {
        "enabled": True, "allow": 2, "deny": 3, "total": 5, "deny_rate": 0.6,
        "top_denied_tools": [], "top_denied_roles": [], "top_deny_reasons": [], "updated_at": None,
    }

    class _ZeroArgExporter:
        def __init__(self, _rig: Any) -> None:
            pass

        def summarize_mcp_rbac(self) -> Dict[str, Any]:
            return dict(sample)

    monkeypatch.setattr("stigmerig.telemetry.TelemetryExporter", _ZeroArgExporter)
    rc_zero = _run_telemetry_cli(argparse.Namespace(subcommand="rbac", json=True, strict=False), rig)
    out_zero = json.loads(capsys.readouterr().out)
    assert rc_zero == 0 and out_zero == sample and "strict" not in out_zero

    calls: List[tuple[tuple[Any, ...], Dict[str, Any]]] = []

    class _RecordingExporter:
        def __init__(self, _rig: Any) -> None:
            pass

        def summarize_mcp_rbac(self, *args: Any, **kwargs: Any) -> Dict[str, Any]:
            calls.append((args, kwargs))
            out = dict(sample)
            if kwargs.get("strict"):
                out["strict"] = True
            return out

    monkeypatch.setattr("stigmerig.telemetry.TelemetryExporter", _RecordingExporter)
    rc_false = _run_telemetry_cli(argparse.Namespace(subcommand="rbac", json=True), rig)
    out_false = json.loads(capsys.readouterr().out)
    rc_true = _run_telemetry_cli(argparse.Namespace(subcommand="rbac", json=True, strict=True), rig)
    out_true = json.loads(capsys.readouterr().out)
    assert calls == [((), {}), ((), {"strict": True})]
    assert rc_false == 0 and "strict" not in out_false
    assert rc_true == 1 and out_true["strict"] is True and out_true["deny"] == 3


def test_direct_run_telemetry_cli_real_parity(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """_run_telemetry_cli output and exit code match `main` CLI dispatch on real rigs."""
    rig_dir = _write_rbac_rig(
        tmp_path / ".stigmerig",
        cfg={"mcp": {"audit_rbac": True}},
        stats={"schema_version": 1, "allow": 1, "deny": 2},
    )
    rig = StigmeRigDB(rig_dir=rig_dir)
    for strict_flag, cli_flags, exp_rc in (
        (False, ["telemetry", "rbac", "--json"], 0),
        (True, ["telemetry", "rbac", "--strict", "--json"], 1),
    ):
        rc_direct = _run_telemetry_cli(argparse.Namespace(subcommand="rbac", json=True, strict=strict_flag), rig)
        out_direct = json.loads(capsys.readouterr().out)
        rc_cli, out_cli_raw, err_cli = _run_cli(["--rig-dir", str(rig_dir), *cli_flags])
        assert rc_direct == exp_rc and rc_cli == exp_rc and err_cli == ""
        assert out_direct == json.loads(out_cli_raw)


def test_guide_sync_and_l1_token_cap(tmp_path: Path) -> None:
    """GUIDE_TOPICS['telemetry'] documents rbac --strict --json and L1 stays <= 250 tokens."""
    telemetry_topic = GUIDE_TOPICS["telemetry"]
    assert "stigmerig telemetry rbac --strict --json" in telemetry_topic["commands"]
    assert "--strict" in telemetry_topic["flags"]
    assert "RBAC" in telemetry_topic["exit_codes"]["1"]
    assert "strict" in telemetry_topic["json_keys"]

    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    l1_text = render_guide(rig_dir=rig_dir, tier="L1")
    assert estimate_text_tokens(l1_text)["estimated_tokens_composite"] <= 250
    assert "stigmerig telemetry rbac --strict --json" in render_guide(rig_dir=rig_dir, topic="telemetry")
