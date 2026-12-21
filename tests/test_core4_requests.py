"""Tests for frozen Core-4 request dataclasses and backward-compatible kwargs forwarding."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from stigmerig.db import StigmeRigDB


def test_task_request_dataclasses_are_frozen_and_exported() -> None:
    from stigmerig import db as db_mod, rules

    for name in ("TaskCompletionRequest", "ReviewSubmission", "ApproveReviewRequest"):
        cls = getattr(rules, name)
        assert dataclasses.is_dataclass(cls)
        assert getattr(db_mod, name) is cls

    req = rules.ReviewSubmission(task_id="TSK-1", agent="b1", summary="ok")
    assert req.evidence_paths == ()
    assert req.lock_tests is False
    with pytest.raises(dataclasses.FrozenInstanceError):
        req.summary = "mutated"  # type: ignore[misc]

    comp = rules.TaskCompletionRequest(task_id="TSK-1", agent="b1")
    assert comp.rework_rounds == 0
    assert comp.tokens_in is None
    app = rules.ApproveReviewRequest(task_id="TSK-1", verifier="v1")
    assert app.approve_health_waiver is False


def test_db_methods_accept_frozen_requests_and_legacy_kwargs(tmp_path: Path) -> None:
    from stigmerig.rules import ApproveReviewRequest, ReviewSubmission, TaskCompletionRequest

    db = StigmeRigDB(rig_dir=tmp_path / ".stigmerig")
    db.init_rig(scaffold_icm=False)
    db.create_task("TSK-R1", "Request review task")
    assert db.claim_task("TSK-R1", "builder-1") is True
    ok, msg = db.submit_for_review(ReviewSubmission(task_id="TSK-R1", agent="builder-1", summary="Ready"))
    assert ok is True, msg
    ok_a, msg_a = db.approve_review(ApproveReviewRequest(task_id="TSK-R1", verifier="verifier-1"))
    assert ok_a is True, msg_a

    db.create_task("TSK-R2", "Request complete task")
    assert db.claim_task("TSK-R2", "builder-1") is True
    ok_c, msg_c = db.complete_task(TaskCompletionRequest(task_id="TSK-R2", agent="builder-1", summary="Done"), verifier="verifier-1")
    assert ok_c is True, msg_c

    with pytest.raises(TypeError):
        db.submit_for_review(ReviewSubmission(task_id="TSK-R1", agent="b", summary="s"), extra_bad=1)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        db.approve_review(ApproveReviewRequest(task_id="TSK-R1", verifier="v"), extra_bad=1)  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        db.complete_task(TaskCompletionRequest(task_id="TSK-R1", agent="b"), extra_bad=1)  # type: ignore[call-arg]


def test_trap_scan_options_frozen_dataclass_and_defaults() -> None:
    from stigmerig.traps_engine import TrapScanOptions

    assert dataclasses.is_dataclass(TrapScanOptions)
    opts = TrapScanOptions(root=".")
    assert opts.paths is None
    assert opts.include_candidates is False
    assert opts.changed_only is False
    assert opts.staged_only is False
    assert opts.json_mode is False
    with pytest.raises(dataclasses.FrozenInstanceError):
        opts.root = "other"  # type: ignore[misc]
