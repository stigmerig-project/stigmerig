"""Hermetic unit tests for TASK-14 cross-model verifier gate and NIST evidence."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Optional

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import load_require_distinct_model_family  # noqa: E402
from stigmerig.nist_report import build_nist_compliance_report  # noqa: E402
from stigmerig.rules import check_distinct_model_family, classify_model_family  # noqa: E402


def _setup_rig(
    tmp_path: Path,
    name: str,
    *,
    require_distinct_model_family: Optional[bool] = None,
) -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=tmp_path / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False)
    if require_distinct_model_family is not None:
        cfg_path = rig.rig_dir / "rig.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.is_file() else {}
        cfg["require_distinct_model_family"] = require_distinct_model_family
        cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    return rig


def _submit_task_for_review(
    rig: StigmeRigDB,
    task_id: str,
    *,
    author: str = "author-agent",
    author_model: Optional[str] = None,
) -> None:
    rig.create_task(task_id, f"Task {task_id}")
    assert rig.claim_task(task_id, agent=author) is True
    ok, msg = rig.submit_for_review(
        task_id,
        agent=author,
        summary="Ready for cross-model verification",
        model_id=author_model,
    )
    assert ok, msg


@pytest.mark.parametrize(
    ("model_id", "expected_family"),
    [
        ("gemini-4-neon", "gemini"),
        ("openrouter/anthropic/claude-3.5-sonnet", "claude"),
        ("ollama:qwen2.5-coder:3b", "qwen"),
        ("gpt-4o", "openai"),
        ("o3-mini", "openai"),
        ("case_a_l4_western_moe", "openai"),
        ("phi-4-mini", "phi"),
        ("gemma4:e2b", "gemma"),
        ("deepseek-r1", "deepseek"),
        ("codestral-2501", "mistral"),
        ("llama-3.3", "llama"),
        ("gemini\u200b", "gemini"),
        ("\uff47\uff45\uff4d\uff49\uff4e\uff49-4-neon", "gemini"),
        (None, "unknown"),
        ("", "unknown"),
        ("   ", "unknown"),
        ("custom-internal-model-v1", "unknown"),
    ],
)
def test_classify_model_family_cases(model_id: Optional[str], expected_family: str) -> None:
    """classify_model_family maps provider/model strings, NFKC/zero-width inputs, and unknowns."""
    assert classify_model_family(model_id) == expected_family


@pytest.mark.parametrize(
    ("author_model", "verifier_model"),
    [
        ("gemini-neon", "case_a_l4_western_moe"),
        ("gemini-neon", "qwen2.5-coder:3b"),
    ],
)
def test_check_distinct_model_family_passes_distinct_families(
    author_model: str,
    verifier_model: str,
) -> None:
    """check_distinct_model_family accepts distinct known model families."""
    ok, msg = check_distinct_model_family(author_model, verifier_model)
    assert ok is True
    assert "Distinct model families verified" in msg


@pytest.mark.parametrize(
    ("author_model", "verifier_model", "expected_fragment"),
    [
        ("gemini-neon", "gemini-flash", "share model family"),
        (None, "qwen2.5-coder:3b", "Author model family is unknown"),
        ("", "qwen2.5-coder:3b", "Author model family is unknown"),
        ("gemini-neon", None, "Verifier model family is unknown"),
        ("gemini-neon", "   ", "Verifier model family is unknown"),
        ("custom-author-model", "custom-verifier-model", "unknown"),
    ],
)
def test_check_distinct_model_family_fails_closed(
    author_model: Optional[str],
    verifier_model: Optional[str],
    expected_fragment: str,
) -> None:
    """check_distinct_model_family fails closed on same-family, missing/blank, and unknown models."""
    ok, msg = check_distinct_model_family(author_model, verifier_model)
    assert ok is False
    assert expected_fragment in msg


def test_load_require_distinct_model_family_default_true_and_invalid(tmp_path: Path) -> None:
    """load_require_distinct_model_family defaults to False, reads True, and rejects non-bools."""
    rig_dir = tmp_path / "cfg_rig" / ".stigmerig"
    rig_dir.mkdir(parents=True)
    assert load_require_distinct_model_family(rig_dir) is False

    cfg_path = rig_dir / "rig.json"
    cfg_path.write_text(json.dumps({"rig_id": "cfg_rig"}) + "\n", encoding="utf-8")
    assert load_require_distinct_model_family(rig_dir) is False

    cfg_path.write_text(json.dumps({"require_distinct_model_family": True}) + "\n", encoding="utf-8")
    assert load_require_distinct_model_family(rig_dir) is True

    for bad_value in ("true", 1, None, ["true"]):
        cfg_path.write_text(json.dumps({"require_distinct_model_family": bad_value}) + "\n", encoding="utf-8")
        with pytest.raises(ValueError, match="require_distinct_model_family"):
            load_require_distinct_model_family(rig_dir)


def test_approve_review_allows_same_family_when_gate_disabled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With require_distinct_model_family=false, same-family review approval remains allowed."""
    monkeypatch.delenv("STIGMERIG_MODEL", raising=False)
    rig = _setup_rig(tmp_path, "gate_off", require_distinct_model_family=False)
    _submit_task_for_review(rig, "TSK-GATE-1", author="author-1", author_model="gemini-neon")

    ok, msg = rig.approve_review("TSK-GATE-1", verifier="verifier-1", model_id="gemini-flash")
    assert ok is True, msg
    task = rig.get_task("TSK-GATE-1")
    assert task is not None
    assert task["status"] == "done"


@pytest.mark.parametrize(
    ("case_id", "author_model", "verifier_model", "expected_fragment"),
    [
        ("same_family", "gemini-neon", "gemini-flash", "share model family"),
        ("missing_author", None, "case_a_l4_western_moe", "Author model family is unknown"),
        ("missing_verifier", "gemini-neon", None, "Verifier model family is unknown"),
        ("unknown_author", "custom-unknown-model", "case_a_l4_western_moe", "unknown"),
    ],
)
def test_approve_review_rejects_non_distinct_or_unknown_models_when_gate_enabled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    case_id: str,
    author_model: Optional[str],
    verifier_model: Optional[str],
    expected_fragment: str,
) -> None:
    """With require_distinct_model_family=true, same-family and missing/unknown models fail closed."""
    monkeypatch.delenv("STIGMERIG_MODEL", raising=False)
    rig = _setup_rig(tmp_path, f"gate_on_{case_id}", require_distinct_model_family=True)
    task_id = f"TSK-GATE-{case_id.upper()}"
    _submit_task_for_review(rig, task_id, author="author-1", author_model=author_model)

    ok, msg = rig.approve_review(task_id, verifier="verifier-1", model_id=verifier_model)
    assert ok is False
    assert expected_fragment in msg
    task = rig.get_task(task_id)
    assert task is not None
    assert task["status"] == "review"


def test_approve_review_allows_distinct_family_when_gate_enabled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With require_distinct_model_family=true, distinct model families succeed."""
    monkeypatch.delenv("STIGMERIG_MODEL", raising=False)
    rig = _setup_rig(tmp_path, "gate_on_distinct", require_distinct_model_family=True)
    _submit_task_for_review(rig, "TSK-GATE-DISTINCT", author="author-1", author_model="gemini-neon")

    ok, msg = rig.approve_review(
        "TSK-GATE-DISTINCT", verifier="verifier-1", model_id="case_a_l4_western_moe"
    )
    assert ok is True, msg
    task = rig.get_task("TSK-GATE-DISTINCT")
    assert task is not None
    assert task["status"] == "done"


def test_extract_review_history_state_and_multi_author_gate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_extract_review_history_state collects author_models and _check_distinct_family_gate checks all."""
    monkeypatch.delenv("STIGMERIG_MODEL", raising=False)
    rig = _setup_rig(tmp_path, "multi_author", require_distinct_model_family=True)
    _submit_task_for_review(rig, "TSK-GATE-6", author="author-1", author_model="gemini-neon")

    history = rig._extract_review_history_state("TSK-GATE-6", "author-1")
    assert history["author_models"] == {"gemini-neon"}

    assert rig._check_distinct_family_gate({"gemini-neon", "claude-3.5-sonnet"}, "gemini-flash") is False
    assert "share model family" in rig._last_distinct_family_error
    assert rig._check_distinct_family_gate({"gemini-neon", "claude-3.5-sonnet"}, "qwen2.5-coder:3b") is True


def test_build_nist_compliance_report_includes_distinct_family_evidence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """build_nist_compliance_report emits distinct_family=True in CAISI Tenets 5, 6 evidence."""
    monkeypatch.delenv("STIGMERIG_MODEL", raising=False)
    rig = _setup_rig(tmp_path, "nist_distinct", require_distinct_model_family=True)
    _submit_task_for_review(rig, "TSK-NIST-1", author="author-1", author_model="gemini-neon")
    ok, msg = rig.approve_review("TSK-NIST-1", verifier="verifier-1", model_id="case_a_l4_western_moe")
    assert ok, msg

    report = build_nist_compliance_report(rig.rig_dir)
    controls = {row["control_id"]: row for row in report["controls"]}
    tenet_5_6 = controls["CAISI Tenets 5, 6"]
    assert "distinct_family=True" in tenet_5_6["evidence"]
    assert "done_tasks=1" in tenet_5_6["evidence"]
