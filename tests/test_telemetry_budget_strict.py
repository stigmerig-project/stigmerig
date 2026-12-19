"""Hermetic unit tests for Cycle 20 Track A: `stigmerig telemetry budget --strict [--json]`."""

from __future__ import annotations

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

from stigmerig.cli import _run_telemetry_budget, main  # noqa: E402
from stigmerig.db import StigmeRigDB, estimate_text_tokens  # noqa: E402
from stigmerig.guide import GUIDE_TOPICS, render_guide  # noqa: E402
from stigmerig.telemetry import TelemetryExporter  # noqa: E402
from stigmerig.ui_actions import build_telemetry_summary  # noqa: E402


def _run_cli(argv: List[str]) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        rc = main(argv)
    return rc, out_buf.getvalue(), err_buf.getvalue()


def _write_budgets(rig_dir: Path, budgets: Any) -> None:
    cfg_path = rig_dir / "rig.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.is_file() else {}
    cfg["budgets"] = budgets
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")


def _init_rig(tmp_path: Path, budgets: Any = None) -> tuple[Path, StigmeRigDB]:
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    if budgets is not None:
        _write_budgets(rig_dir, budgets)
    return rig_dir, rig


def _record_usage(rig: StigmeRigDB, task_id: str, tokens_in: int, tokens_out: int, cost_usd: float) -> None:
    rig.create_task(task_id, f"Task {task_id}")
    rig.record_task_usage(
        task_id,
        "claim",
        {"tokens_in": tokens_in, "tokens_out": tokens_out, "cost_usd": cost_usd},
    )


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
    """Default telemetry budget without --strict omits 'strict' and exits 0/0/0/2."""
    rig_dir, rig = _init_rig(tmp_path)
    exporter = TelemetryExporter(rig)

    assert "strict" not in exporter.evaluate_budget_status()
    rc_u_txt, out_u_txt, _ = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget"])
    rc_u_json, out_u_json, _ = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget", "--json"])
    assert rc_u_txt == 0 and "status=unconfigured" in out_u_txt
    assert rc_u_json == 0 and "strict" not in json.loads(out_u_json)

    _write_budgets(rig_dir, {"max_tokens": 1000, "max_usd": 10.0, "warn_ratio": 0.80})
    for idx, (tok, cost, exp_status, exp_rc) in enumerate(
        [(200, 1.0, "ok", 0), (650, 1.0, "downgrade", 0), (200, 1.0, "halt", 2)]
    ):
        _record_usage(rig, f"TSK-DEF-{idx}", tok, 0, cost)
        assert "strict" not in exporter.evaluate_budget_status()
        rc_t, out_t, _ = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget"])
        rc_j, out_j, _ = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget", "--json"])
        payload = json.loads(out_j)
        assert rc_t == exp_rc and f"status={exp_status}" in out_t
        assert rc_j == exp_rc and payload["status"] == exp_status and "strict" not in payload


def test_strict_unconfigured_and_ok_states(tmp_path: Path) -> None:
    """--strict exits 0 with strict=True on unconfigured and ok states in text and JSON."""
    rig_u, _ = _init_rig(tmp_path / "unconf")
    rc_u_txt, out_u_txt, _ = _run_cli(["--rig-dir", str(rig_u), "telemetry", "budget", "--strict"])
    rc_u_json, out_u_json, _ = _run_cli(["--rig-dir", str(rig_u), "telemetry", "budget", "--strict", "--json"])
    payload_u = json.loads(out_u_json)
    assert rc_u_txt == 0 and "status=unconfigured" in out_u_txt
    assert rc_u_json == 0 and payload_u["status"] == "unconfigured" and payload_u["strict"] is True

    rig_ok, db_ok = _init_rig(tmp_path / "ok", {"max_tokens": 1000, "max_usd": 10.0, "warn_ratio": 0.80})
    _record_usage(db_ok, "TSK-OK-1", 400, 100, 2.0)
    rc_o_txt, out_o_txt, _ = _run_cli(["--rig-dir", str(rig_ok), "telemetry", "budget", "--strict"])
    rc_o_json, out_o_json, _ = _run_cli(["--rig-dir", str(rig_ok), "telemetry", "budget", "--strict", "--json"])
    payload_o = json.loads(out_o_json)
    assert rc_o_txt == 0 and "status=ok" in out_o_txt
    assert rc_o_json == 0 and payload_o["status"] == "ok" and payload_o["strict"] is True


def test_strict_downgrade_driven_by_tokens_and_usd(tmp_path: Path) -> None:
    """--strict exits 1 on downgrade driven by tokens or separately by USD."""
    rig_tok, db_tok = _init_rig(tmp_path / "tok", {"max_tokens": 1000, "max_usd": 10.0, "warn_ratio": 0.80})
    _record_usage(db_tok, "TSK-TOK-1", 800, 50, 1.0)
    rc_tt, out_tt, _ = _run_cli(["--rig-dir", str(rig_tok), "telemetry", "budget", "--strict"])
    rc_tj, out_tj, _ = _run_cli(["--rig-dir", str(rig_tok), "telemetry", "budget", "--strict", "--json"])
    tok_json = json.loads(out_tj)
    assert rc_tt == 1 and "status=downgrade" in out_tt and "action=downgrade_model" in out_tt
    assert rc_tj == 1 and tok_json["status"] == "downgrade"
    assert tok_json["recommended_action"] == "downgrade_model" and tok_json["strict"] is True

    rig_usd, db_usd = _init_rig(tmp_path / "usd", {"max_tokens": 1000, "max_usd": 10.0, "warn_ratio": 0.80})
    _record_usage(db_usd, "TSK-USD-1", 50, 50, 8.5)
    rc_ut, out_ut, _ = _run_cli(["--rig-dir", str(rig_usd), "telemetry", "budget", "--strict"])
    rc_uj, out_uj, _ = _run_cli(["--rig-dir", str(rig_usd), "telemetry", "budget", "--strict", "--json"])
    usd_json = json.loads(out_uj)
    assert rc_ut == 1 and "status=downgrade" in out_ut and "action=downgrade_model" in out_ut
    assert rc_uj == 1 and usd_json["status"] == "downgrade"
    assert usd_json["recommended_action"] == "downgrade_model" and usd_json["strict"] is True


def test_strict_halt_preserves_exit_two(tmp_path: Path) -> None:
    """--strict preserves exit code 2 (not 1) on halt in both text and JSON."""
    rig_dir, rig = _init_rig(tmp_path, {"max_tokens": 1000, "max_usd": 10.0, "warn_ratio": 0.80})
    _record_usage(rig, "TSK-HALT-1", 700, 400, 2.0)

    rc_txt, out_txt, _ = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget", "--strict"])
    rc_json, out_json, _ = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget", "--strict", "--json"])
    payload = json.loads(out_json)

    assert rc_txt == 2 and "status=halt" in out_txt and "action=halt_circuit_breaker" in out_txt
    assert rc_json == 2
    assert payload["status"] == "halt"
    assert payload["recommended_action"] == "halt_circuit_breaker"
    assert payload["strict"] is True


@pytest.mark.parametrize(
    ("spent_tokens", "expected_status", "expected_rc", "expected_ratio"),
    [
        (8000, "downgrade", 1, 0.8),
        (9999, "downgrade", 1, 0.9999),
        (10000, "halt", 2, 1.0),
    ],
)
def test_strict_boundary_ratios(
    tmp_path: Path,
    spent_tokens: int,
    expected_status: str,
    expected_rc: int,
    expected_ratio: float,
) -> None:
    """Boundary ratios 0.80, 0.9999, and 1.0 map accurately under --strict."""
    rig_dir, rig = _init_rig(tmp_path, {"max_tokens": 10000, "max_usd": 100.0, "warn_ratio": 0.80})
    _record_usage(rig, "TSK-BOUND", spent_tokens, 0, 1.0)

    direct = TelemetryExporter(rig).evaluate_budget_status(strict=True)
    assert direct["status"] == expected_status
    assert direct["token_ratio"] == pytest.approx(expected_ratio)
    assert direct["strict"] is True

    rc, out, _ = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget", "--strict", "--json"])
    payload = json.loads(out)
    assert rc == expected_rc
    assert payload["status"] == expected_status
    assert payload["token_ratio"] == pytest.approx(expected_ratio)
    assert payload["strict"] is True


def test_strict_json_zero_disk_writes(tmp_path: Path) -> None:
    """telemetry budget --strict --json performs zero disk writes in rig directory."""
    rig_dir, rig = _init_rig(tmp_path, {"max_tokens": 1000, "max_usd": 10.0, "warn_ratio": 0.80})
    _record_usage(rig, "TSK-RO-1", 850, 0, 1.0)

    before = _snapshot_tree(tmp_path)
    rc, out, err = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget", "--strict", "--json"])
    after = _snapshot_tree(tmp_path)

    assert rc == 1
    assert err == ""
    assert json.loads(out)["status"] == "downgrade"
    assert after == before


@pytest.mark.parametrize(
    "bad_budgets",
    [
        {"max_tokens": 0, "warn_ratio": 0.80},
        {"max_tokens": -10, "warn_ratio": 0.80},
        {"max_tokens": 1000, "warn_ratio": 1.0},
        {"max_tokens": 1000, "warn_ratio": 1.2},
    ],
)
def test_strict_invalid_budgets_exits_one_with_stderr(tmp_path: Path, bad_budgets: Dict[str, Any]) -> None:
    """Invalid budgets config exits 1 cleanly with an error message on stderr."""
    rig_dir, _ = _init_rig(tmp_path, bad_budgets)
    rc, out, err = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget", "--strict", "--json"])
    assert rc == 1
    assert out == ""
    assert "[ERROR]" in err


def test_non_leakage_into_sibling_callers(tmp_path: Path) -> None:
    """export_metrics_json and build_telemetry_summary omit 'strict' from budget_status."""
    rig_dir, rig = _init_rig(tmp_path, {"max_tokens": 1000, "max_usd": 10.0, "warn_ratio": 0.80})
    _record_usage(rig, "TSK-SIB-1", 850, 0, 1.0)
    exporter = TelemetryExporter(rig)

    assert exporter.evaluate_budget_status(strict=True)["strict"] is True
    metrics_budget = exporter.export_metrics_json()["budget_status"]
    summary_budget = build_telemetry_summary(rig_dir)["budget_status"]

    assert metrics_budget["status"] == "downgrade"
    assert summary_budget["status"] == "downgrade"
    assert "strict" not in metrics_budget
    assert "strict" not in summary_budget


def test_stub_exporter_zero_arg_compat(capsys: pytest.CaptureFixture[str]) -> None:
    """_run_telemetry_budget supports 0-arg evaluate_budget_status() when strict=False."""

    class _ZeroArgExporter:
        def evaluate_budget_status(self) -> Dict[str, Any]:
            return {
                "status": "downgrade",
                "recommended_action": "downgrade_model",
                "spent_tokens": 800,
                "spent_usd": 1.0,
                "token_ratio": 0.8,
                "cost_ratio": 0.1,
            }

    rc = _run_telemetry_budget(_ZeroArgExporter(), as_json=True, strict=False)
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert rc == 0
    assert captured.err == ""
    assert payload["status"] == "downgrade"
    assert "strict" not in payload


def test_guide_topics_and_l1_token_cap(tmp_path: Path) -> None:
    """GUIDE_TOPICS includes strict flags/commands/keys and L1 guide stays <= 250 tokens."""
    telemetry_topic = GUIDE_TOPICS["telemetry"]
    assert "stigmerig telemetry budget --strict --json" in telemetry_topic["commands"]
    assert "--strict" in telemetry_topic["flags"]
    assert "strict" in telemetry_topic["json_keys"]
    assert "stigmerig doctor --check-skills --strict --json" in GUIDE_TOPICS["doctor"]["commands"]

    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    l1_text = render_guide(rig_dir=rig_dir, tier="L1")
    assert estimate_text_tokens(l1_text)["estimated_tokens_composite"] <= 250
