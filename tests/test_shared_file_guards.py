"""Hermetic unit tests for Cycle 34 Track A shared _read_regular_nonlink_text guards."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli_dispatch, db as db_mod, db_helpers, nist_report, telemetry, ui_actions  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.rules import BudgetEnvelope  # noqa: E402


def _init_rig(tmp_path: Path, name: str = "ws") -> StigmeRigDB:
    """Create an isolated StigmeRigDB workspace without ICM scaffolding."""
    rig = StigmeRigDB(rig_dir=tmp_path / name / ".stigmerig")
    rig.init_rig(scaffold_icm=False, sync_icm=False)
    return rig


def test_read_regular_nonlink_text_valid_missing_and_utf8_modes(tmp_path: Path) -> None:
    """_read_regular_nonlink_text reads UTF-8, returns None on missing, and honors errors mode."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    valid_path = rig_dir / "valid.txt"
    valid_path.write_text("alpha\nbeta\n", encoding="utf-8", newline="\n")

    assert db_helpers._read_regular_nonlink_text(valid_path, rig_dir) == "alpha\nbeta\n"
    assert db_helpers._read_regular_nonlink_text(rig_dir / "missing.txt", rig_dir) is None

    bad_utf8 = rig_dir / "bad_utf8.txt"
    bad_utf8.write_bytes(b"hello\xffworld")
    assert db_helpers._read_regular_nonlink_text(bad_utf8, rig_dir) is None
    assert db_helpers._read_regular_nonlink_text(bad_utf8, rig_dir, errors="replace") == "hello\ufffdworld"


def test_read_regular_nonlink_text_max_bytes_bounds(tmp_path: Path) -> None:
    """_read_regular_nonlink_text enforces both custom max_bytes and _MAX_TELEMETRY_FILE_BYTES."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)

    small_ok = rig_dir / "exact5.txt"
    small_ok.write_bytes(b"12345")
    assert db_helpers._read_regular_nonlink_text(small_ok, rig_dir, max_bytes=5) == "12345"

    small_over = rig_dir / "over5.txt"
    small_over.write_bytes(b"123456")
    assert db_helpers._read_regular_nonlink_text(small_over, rig_dir, max_bytes=5) is None

    default_over = rig_dir / "over_default.txt"
    default_over.write_bytes(b"a" * (db_helpers._MAX_TELEMETRY_FILE_BYTES + 1))
    assert db_helpers._read_regular_nonlink_text(default_over, rig_dir) is None


@pytest.mark.parametrize("flag_target", ["path", "rig_dir"])
def test_read_regular_nonlink_text_rejects_reparse_links(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    flag_target: str,
) -> None:
    """_read_regular_nonlink_text returns None when path or rig_dir is flagged as a reparse link."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    fpath = rig_dir / "data.txt"
    fpath.write_text("ok", encoding="utf-8")

    flagged = fpath if flag_target == "path" else rig_dir
    monkeypatch.setattr(db_helpers, "_is_reparse_link", lambda p: Path(p) == flagged)

    assert db_helpers._read_regular_nonlink_text(fpath, rig_dir) is None


def test_telemetry_reexports_shared_file_guards() -> None:
    """telemetry re-exports _MAX_TELEMETRY_FILE_BYTES and _read_regular_nonlink_text identically."""
    assert telemetry._MAX_TELEMETRY_FILE_BYTES is db_helpers._MAX_TELEMETRY_FILE_BYTES
    assert telemetry._read_regular_nonlink_text is db_helpers._read_regular_nonlink_text


def test_load_budget_envelope_guards_and_valid_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """load_budget_envelope returns BudgetEnvelope on valid rig.json and None on guarded failures."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    cfg_path = rig_dir / "rig.json"

    cfg_path.write_text(
        json.dumps({"budgets": {"max_tokens": 12000, "max_usd": 3.5, "warn_ratio": 0.75}}),
        encoding="utf-8",
    )
    env = db_helpers.load_budget_envelope(rig_dir)
    assert isinstance(env, BudgetEnvelope)
    assert env == BudgetEnvelope(max_tokens=12000, max_usd=3.5, warn_ratio=0.75)

    with monkeypatch.context() as mp:
        mp.setattr(db_helpers, "_is_reparse_link", lambda p: Path(p) == cfg_path)
        assert db_helpers.load_budget_envelope(rig_dir) is None

    cfg_path.write_text("{not valid json", encoding="utf-8")
    assert db_helpers.load_budget_envelope(rig_dir) is None

    cfg_path.write_text(
        json.dumps({"budgets": {"max_tokens": 100}, "pad": "p" * db_helpers._MAX_TELEMETRY_FILE_BYTES}),
        encoding="utf-8",
    )
    assert db_helpers.load_budget_envelope(rig_dir) is None


def test_nist_read_rig_json_safe_guards_and_valid_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_read_rig_json_safe returns dict on valid JSON and None on symlink, oversize, non-dict, or bad UTF-8."""
    rig_dir = tmp_path / ".stigmerig"
    rig_dir.mkdir(parents=True)
    cfg_path = rig_dir / "rig.json"

    cfg_path.write_text(json.dumps({"profile": "enterprise", "max_pending_review": 3}), encoding="utf-8")
    assert nist_report._read_rig_json_safe(rig_dir) == {"profile": "enterprise", "max_pending_review": 3}

    with monkeypatch.context() as mp:
        mp.setattr(db_helpers, "_is_reparse_link", lambda p: Path(p) == cfg_path)
        assert nist_report._read_rig_json_safe(rig_dir) is None

    cfg_path.write_text(json.dumps(["not", "a", "dict"]), encoding="utf-8")
    assert nist_report._read_rig_json_safe(rig_dir) is None

    cfg_path.write_bytes(b"\xff\xfe{}")
    assert nist_report._read_rig_json_safe(rig_dir) is None

    cfg_path.write_text(
        json.dumps({"pad": "p" * db_helpers._MAX_TELEMETRY_FILE_BYTES}),
        encoding="utf-8",
    )
    assert nist_report._read_rig_json_safe(rig_dir) is None


@pytest.mark.parametrize("cand_attr", ["_raw_rig_dir", "_input_rig_dir", "rig_dir", "friction_path"])
def test_read_friction_rejects_link_or_junction_candidates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cand_attr: str,
) -> None:
    """StigmeRigDB.read_friction raises ValueError when any rig/friction candidate is a link or junction."""
    rig = _init_rig(tmp_path, name=f"rf_{cand_attr}")
    rig.friction_path.write_text(json.dumps({"note": "valid"}) + "\n", encoding="utf-8")

    if cand_attr in ("_raw_rig_dir", "_input_rig_dir"):
        target = tmp_path / f"distinct_{cand_attr}"
        monkeypatch.setattr(rig, cand_attr, target)
    else:
        target = Path(getattr(rig, cand_attr))

    monkeypatch.setattr(db_mod, "_is_link_or_junction", lambda p: Path(p) == target)

    with pytest.raises(ValueError, match="Refusing symlink or junction"):
        rig.read_friction()


def test_read_friction_returns_empty_when_oversized(tmp_path: Path) -> None:
    """StigmeRigDB.read_friction returns [] when friction.jsonl exceeds 1 MiB."""
    rig = _init_rig(tmp_path, name="rf_big")
    oversized_line = json.dumps({"note": "n" * db_helpers._MAX_TELEMETRY_FILE_BYTES}) + "\n"
    rig.friction_path.write_text(oversized_line, encoding="utf-8")

    assert rig.read_friction() == []


def test_build_telemetry_summary_friction_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """build_telemetry_summary reports friction_count == 0 when friction.jsonl is symlinked or >1 MiB."""
    rig = _init_rig(tmp_path, name="ui_summary")
    rig.friction_path.write_text(json.dumps({"note": "one active friction"}) + "\n", encoding="utf-8")

    assert ui_actions.build_telemetry_summary(rig.rig_dir)["friction_count"] == 1

    with monkeypatch.context() as mp:
        mp.setattr(db_helpers, "_is_reparse_link", lambda p: Path(p) == rig.friction_path)
        assert ui_actions.build_telemetry_summary(rig.rig_dir)["friction_count"] == 0

    rig.friction_path.write_text(
        json.dumps({"note": "p" * db_helpers._MAX_TELEMETRY_FILE_BYTES}) + "\n",
        encoding="utf-8",
    )
    assert ui_actions.build_telemetry_summary(rig.rig_dir)["friction_count"] == 0


@pytest.mark.parametrize("cand_attr", ["_raw_rig_dir", "_input_rig_dir", "rig_dir", "friction_path"])
def test_load_press_inputs_returns_empty_friction_on_reparse_link(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cand_attr: str,
) -> None:
    """_load_press_inputs returns empty friction list when any path candidate is flagged by _is_reparse_link."""
    rig = _init_rig(tmp_path, name=f"press_{cand_attr}")
    rig.friction_path.write_text(json.dumps({"note": "should be skipped"}) + "\n", encoding="utf-8")

    if cand_attr in ("_raw_rig_dir", "_input_rig_dir"):
        target = tmp_path / f"distinct_{cand_attr}"
        monkeypatch.setattr(rig, cand_attr, target)
    elif cand_attr == "friction_path":
        target = rig.rig_dir / "friction.jsonl"
    else:
        target = rig.rig_dir

    monkeypatch.setattr(db_helpers, "_is_reparse_link", lambda p: Path(p) == target)

    _, _, friction, _ = cli_dispatch._load_press_inputs(rig)
    assert friction == []


def test_load_press_inputs_sanitizes_friction_and_redacts_secret(tmp_path: Path) -> None:
    """_load_press_inputs returns sanitized friction entries and redacts synthetic secrets."""
    rig = _init_rig(tmp_path, name="press_clean")
    synthetic_secret = "sk_" + "test_" + ("x" * 16)
    lines = [
        json.dumps({
            "ts": "2026-01-02T03:04:05Z",
            "task_id": "TSK-1",
            "agent": "CoderA",
            "stage": "review",
            "note": f"token {synthetic_secret} leaked",
            "extra_key": "must_be_dropped",
        }),
        json.dumps({
            "ts": "2026-01-02T03:05:00Z",
            "task_id": "TSK-2",
            "agent": "CoderB",
            "stage": "verify",
            "note": "clean friction note",
        }),
    ]
    rig.friction_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    _, _, friction, _ = cli_dispatch._load_press_inputs(rig)
    assert len(friction) == 2
    assert friction[0] == {
        "ts": "2026-01-02T03:04:05Z",
        "task_id": "TSK-1",
        "agent": "CoderA",
        "stage": "review",
        "note": "<redacted>",
    }
    assert friction[1] == {
        "ts": "2026-01-02T03:05:00Z",
        "task_id": "TSK-2",
        "agent": "CoderB",
        "stage": "verify",
        "note": "clean friction note",
    }
    assert synthetic_secret not in json.dumps(friction)
