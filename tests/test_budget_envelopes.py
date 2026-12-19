"""Hermetic unit tests for TASK-5 token/dollar budget envelopes and circuit breakers."""

from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
import math
from pathlib import Path
import sys
from typing import Any, Dict, List

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.cli import main  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import load_budget_envelope  # noqa: E402
from stigmerig.rules import (  # noqa: E402
    BudgetEnvelope,
    BudgetVerdict,
    _validate_budget_inputs,
    evaluate_budget_envelope,
)
from stigmerig.telemetry import TelemetryExporter  # noqa: E402
from stigmerig.ui_actions import build_telemetry_summary  # noqa: E402


def _run_cli(argv: List[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


def _write_rig_budgets(rig_dir: Path, budgets: Any) -> None:
    cfg_path = rig_dir / "rig.json"
    cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.is_file() else {}
    cfg["budgets"] = budgets
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")


def test_evaluate_budget_envelope_transitions() -> None:
    """evaluate_budget_envelope transitions ok -> downgrade -> halt for token and USD limits."""
    tok_env = BudgetEnvelope(max_tokens=1000, warn_ratio=0.80)
    ok_tok = evaluate_budget_envelope(799, 0.0, tok_env)
    assert ok_tok == BudgetVerdict(
        status="ok",
        recommended_action="proceed",
        token_ratio=0.799,
        cost_ratio=0.0,
        reason=ok_tok.reason,
    )

    warn_tok = evaluate_budget_envelope(800, 0.0, tok_env)
    assert warn_tok.status == "downgrade"
    assert warn_tok.recommended_action == "downgrade_model"
    assert warn_tok.token_ratio == 0.8

    near_halt_tok = evaluate_budget_envelope(999, 0.0, tok_env)
    assert near_halt_tok.status == "downgrade"
    assert near_halt_tok.recommended_action == "downgrade_model"

    halt_tok = evaluate_budget_envelope(1000, 0.0, tok_env)
    assert halt_tok.status == "halt"
    assert halt_tok.recommended_action == "halt_circuit_breaker"
    assert halt_tok.token_ratio == 1.0

    usd_env = BudgetEnvelope(max_usd=10.0, warn_ratio=0.80)
    ok_usd = evaluate_budget_envelope(0, 7.99, usd_env)
    assert ok_usd.status == "ok"
    assert ok_usd.recommended_action == "proceed"
    assert ok_usd.cost_ratio == 0.799

    warn_usd = evaluate_budget_envelope(0, 8.0, usd_env)
    assert warn_usd.status == "downgrade"
    assert warn_usd.recommended_action == "downgrade_model"
    assert warn_usd.cost_ratio == 0.8

    near_halt_usd = evaluate_budget_envelope(0, 9.99, usd_env)
    assert near_halt_usd.status == "downgrade"
    assert near_halt_usd.recommended_action == "downgrade_model"

    halt_usd = evaluate_budget_envelope(0, 10.0, usd_env)
    assert halt_usd.status == "halt"
    assert halt_usd.recommended_action == "halt_circuit_breaker"
    assert halt_usd.cost_ratio == 1.0

    both_env = BudgetEnvelope(max_tokens=1000, max_usd=10.0, warn_ratio=0.80)
    usd_drives_downgrade = evaluate_budget_envelope(100, 8.5, both_env)
    assert usd_drives_downgrade.status == "downgrade"
    assert usd_drives_downgrade.recommended_action == "downgrade_model"

    tok_drives_halt = evaluate_budget_envelope(1100, 1.0, both_env)
    assert tok_drives_halt.status == "halt"
    assert tok_drives_halt.recommended_action == "halt_circuit_breaker"

    unbounded = evaluate_budget_envelope(5000, 25.0, BudgetEnvelope())
    assert unbounded.status == "ok"
    assert unbounded.recommended_action == "proceed"
    assert unbounded.token_ratio == 0.0
    assert unbounded.cost_ratio == 0.0


def test_validate_budget_inputs_rejects_invalid_values() -> None:
    """_validate_budget_inputs and evaluate_budget_envelope reject negative, bool, NaN/Inf, and invalid limits."""
    valid_env = BudgetEnvelope(max_tokens=100, max_usd=5.0, warn_ratio=0.80)

    for bad_tokens in (-1, True, False, 1.5, "10"):
        with pytest.raises(ValueError, match="spent_tokens"):
            _validate_budget_inputs(bad_tokens, 0.0, valid_env)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="spent_tokens"):
            evaluate_budget_envelope(bad_tokens, 0.0, valid_env)  # type: ignore[arg-type]

    for bad_usd in (-0.01, -1, True, False, math.nan, math.inf, -math.inf, "1.0"):
        with pytest.raises(ValueError, match="spent_usd"):
            _validate_budget_inputs(0, bad_usd, valid_env)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="spent_usd"):
            evaluate_budget_envelope(0, bad_usd, valid_env)  # type: ignore[arg-type]

    for bad_warn in (0.0, 1.0, 1.5, -0.1, True, False, math.nan, math.inf, -math.inf):
        env = BudgetEnvelope(max_tokens=100, max_usd=5.0, warn_ratio=bad_warn)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="warn_ratio"):
            _validate_budget_inputs(0, 0.0, env)
        with pytest.raises(ValueError, match="warn_ratio"):
            evaluate_budget_envelope(0, 0.0, env)

    for bad_max_tokens in (0, -1, True, False, 10.5):
        env = BudgetEnvelope(max_tokens=bad_max_tokens, warn_ratio=0.80)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="max_tokens"):
            _validate_budget_inputs(0, 0.0, env)
        with pytest.raises(ValueError, match="max_tokens"):
            evaluate_budget_envelope(0, 0.0, env)

    for bad_max_usd in (0, 0.0, -5.0, True, False, math.nan, math.inf, -math.inf):
        env = BudgetEnvelope(max_usd=bad_max_usd, warn_ratio=0.80)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="max_usd"):
            _validate_budget_inputs(0, 0.0, env)
        with pytest.raises(ValueError, match="max_usd"):
            evaluate_budget_envelope(0, 0.0, env)


def test_load_budget_envelope_absent_valid_and_invalid(tmp_path: Path) -> None:
    """load_budget_envelope handles absent rig.json/budgets, parses valid dicts, and rejects non-dict budgets."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)

    assert load_budget_envelope(rig_dir) is None

    (rig_dir / "rig.json").write_text(json.dumps({"project": "demo"}), encoding="utf-8")
    assert load_budget_envelope(rig_dir) is None

    _write_rig_budgets(rig_dir, None)
    assert load_budget_envelope(rig_dir) is None

    _write_rig_budgets(rig_dir, {"max_tokens": 5000, "max_usd": 12.5})
    default_warn = load_budget_envelope(rig_dir)
    assert default_warn == BudgetEnvelope(max_tokens=5000, max_usd=12.5, warn_ratio=0.80)

    _write_rig_budgets(rig_dir, {"max_tokens": 2000, "max_usd": 4.0, "warn_ratio": 0.75})
    custom_warn = load_budget_envelope(rig_dir)
    assert custom_warn == BudgetEnvelope(max_tokens=2000, max_usd=4.0, warn_ratio=0.75)

    for bad_budgets in (["not-a-dict"], "100", 42, True):
        _write_rig_budgets(rig_dir, bad_budgets)
        with pytest.raises(ValueError, match="budgets"):
            load_budget_envelope(rig_dir)


def test_telemetry_exporter_budget_status_and_metrics_json(tmp_path: Path) -> None:
    """TelemetryExporter.evaluate_budget_status and export_metrics_json reflect unconfigured, ok, downgrade, and halt."""
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    exporter = TelemetryExporter(rig)

    unconfigured = exporter.evaluate_budget_status()
    assert unconfigured["status"] == "unconfigured"
    assert unconfigured["recommended_action"] == "proceed"
    assert exporter.export_metrics_json()["budget_status"] == unconfigured

    _write_rig_budgets(rig_dir, {"max_tokens": 1000, "max_usd": 10.0, "warn_ratio": 0.80})
    rig.create_task("TSK-1", "Budget test task")

    rig.record_task_usage("TSK-1", "claim", {"tokens_in": 300, "tokens_out": 200, "cost_usd": 2.0})
    ok_status = exporter.evaluate_budget_status()
    assert ok_status["status"] == "ok"
    assert ok_status["recommended_action"] == "proceed"
    assert ok_status["spent_tokens"] == 500
    assert ok_status["token_ratio"] == 0.5
    assert exporter.export_metrics_json()["budget_status"] == ok_status

    rig.record_task_usage("TSK-1", "review", {"tokens_in": 250, "tokens_out": 50, "cost_usd": 2.0})
    downgrade_status = exporter.evaluate_budget_status()
    assert downgrade_status["status"] == "downgrade"
    assert downgrade_status["recommended_action"] == "downgrade_model"
    assert downgrade_status["spent_tokens"] == 800
    assert downgrade_status["token_ratio"] == 0.8
    assert exporter.export_metrics_json()["budget_status"] == downgrade_status

    rig.record_task_usage("TSK-1", "done", {"tokens_in": 150, "tokens_out": 50, "cost_usd": 1.0})
    halt_status = exporter.evaluate_budget_status()
    assert halt_status["status"] == "halt"
    assert halt_status["recommended_action"] == "halt_circuit_breaker"
    assert halt_status["spent_tokens"] == 1000
    assert halt_status["token_ratio"] == 1.0
    assert exporter.export_metrics_json()["budget_status"] == halt_status


def test_build_telemetry_summary_includes_budget_status(tmp_path: Path) -> None:
    """build_telemetry_summary includes budget_status for unconfigured and configured rigs."""
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)

    summary_unconfigured = build_telemetry_summary(rig_dir)
    assert summary_unconfigured["budget_status"]["status"] == "unconfigured"
    assert summary_unconfigured["budget_status"]["recommended_action"] == "proceed"

    _write_rig_budgets(rig_dir, {"max_tokens": 500, "max_usd": 5.0, "warn_ratio": 0.80})
    rig.create_task("TSK-2", "Summary budget task")
    rig.record_task_usage("TSK-2", "done", {"tokens_in": 300, "tokens_out": 150, "cost_usd": 1.0})

    summary_downgrade = build_telemetry_summary(rig_dir)
    assert summary_downgrade["budget_status"]["status"] == "downgrade"
    assert summary_downgrade["budget_status"]["recommended_action"] == "downgrade_model"
    assert summary_downgrade["budget_status"]["spent_tokens"] == 450


def test_cli_telemetry_budget_exit_codes_and_json(tmp_path: Path) -> None:
    """CLI telemetry budget [--json] exits 0 on unconfigured/ok/downgrade and 2 on halt."""
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)

    rc_unconf_txt, out_unconf_txt = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget"])
    assert rc_unconf_txt == 0
    assert "status=unconfigured" in out_unconf_txt

    rc_unconf_json, out_unconf_json = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget", "--json"])
    assert rc_unconf_json == 0
    assert json.loads(out_unconf_json)["status"] == "unconfigured"

    _write_rig_budgets(rig_dir, {"max_tokens": 1000, "max_usd": 10.0, "warn_ratio": 0.80})
    rig.create_task("TSK-3", "CLI budget task")

    rig.record_task_usage("TSK-3", "claim", {"tokens_in": 100, "tokens_out": 100, "cost_usd": 1.0})
    rc_ok_txt, out_ok_txt = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget"])
    assert rc_ok_txt == 0
    assert "status=ok" in out_ok_txt

    rc_ok_json, out_ok_json = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget", "--json"])
    assert rc_ok_json == 0
    assert json.loads(out_ok_json)["status"] == "ok"

    rig.record_task_usage("TSK-3", "review", {"tokens_in": 500, "tokens_out": 150, "cost_usd": 1.0})
    rc_warn_txt, out_warn_txt = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget"])
    assert rc_warn_txt == 0
    assert "status=downgrade" in out_warn_txt

    rc_warn_json, out_warn_json = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget", "--json"])
    assert rc_warn_json == 0
    warn_payload: Dict[str, Any] = json.loads(out_warn_json)
    assert warn_payload["status"] == "downgrade"
    assert warn_payload["recommended_action"] == "downgrade_model"

    rig.record_task_usage("TSK-3", "done", {"tokens_in": 100, "tokens_out": 100, "cost_usd": 1.0})
    rc_halt_txt, out_halt_txt = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget"])
    assert rc_halt_txt == 2
    assert "status=halt" in out_halt_txt

    rc_halt_json, out_halt_json = _run_cli(["--rig-dir", str(rig_dir), "telemetry", "budget", "--json"])
    assert rc_halt_json == 2
    halt_payload: Dict[str, Any] = json.loads(out_halt_json)
    assert halt_payload["status"] == "halt"
    assert halt_payload["recommended_action"] == "halt_circuit_breaker"
