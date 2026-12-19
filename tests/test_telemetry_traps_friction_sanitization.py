"""Hermetic unit tests for Cycle 33 Track A traps.json and friction.jsonl sanitization."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli  # noqa: E402
from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.telemetry import (  # noqa: E402
    TelemetryExporter,
    _load_friction_jsonl_safe,
    render_friction_report,
)
from stigmerig.ui_actions import _load_visible_press_data, build_press_payload  # noqa: E402

_ALLOWED_FRICTION_KEYS = {"ts", "task_id", "agent", "stage", "note"}
_ALLOWED_TRAP_KEYS = {
    "id",
    "title",
    "reason",
    "trigger_pattern",
    "status",
    "occurrences",
    "promotion_candidate",
    "first_seen_at",
    "last_seen_at",
}


def _synthetic_canaries() -> dict[str, str]:
    """Construct synthetic secret/canary strings dynamically for zero entropy."""
    return {
        "sk_live": "sk_" + "live_" + "abc123def456ghi789",
        "ghp": "gh" + "p_" + ("A" * 24),
        "akia": "AK" + "IA" + ("0" * 16),
        "bearer": "Bea" + "rer " + ("x" * 24),
    }


def _init_rig(tmp_path: Path) -> StigmeRigDB:
    """Create an isolated StigmeRigDB workspace without ICM scaffolding."""
    rig = StigmeRigDB(rig_dir=tmp_path / "ws" / ".stigmerig")
    rig.init_rig(scaffold_icm=False, sync_icm=False)
    return rig


def _assert_no_secrets_or_markers(text: str, values: list[str]) -> None:
    """Assert none of the sensitive strings or canary markers appear in output."""
    for val in values:
        assert val not in text


def _simulate_symlink(path: Path, target: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Create a real symlink when OS allows, otherwise force Path.is_symlink True."""
    try:
        path.symlink_to(target)
        return
    except OSError:
        pass
    orig_is_symlink = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == path or orig_is_symlink(self))


def test_traps_escaping_registry_path_fails_closed(tmp_path: Path) -> None:
    """Escaping traps.registry_path in rig.json fails closed to zero traps without raising."""
    rig = _init_rig(tmp_path)
    outside = tmp_path / "outside" / "traps.json"
    outside.parent.mkdir(parents=True, exist_ok=True)
    outside.write_text(
        json.dumps({"traps": [{"id": "TRAP-ESC", "occurrences": 5, "status": "open"}]}),
        encoding="utf-8",
    )
    (rig.rig_dir / "rig.json").write_text(
        json.dumps({"traps": {"registry_path": "../outside/traps.json"}}),
        encoding="utf-8",
    )

    blocked = TelemetryExporter(rig).export_metrics_json()["governance_and_topology"]["blocked_reasons"]
    assert blocked["total_traps"] == 0
    assert blocked["recurring_candidates"] == []


def test_traps_symlink_and_oversized_cap_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Symlinked or >1 MiB traps.json fails closed in export_metrics_json() without raising."""
    rig = _init_rig(tmp_path)
    traps_path = rig.rig_dir / "traps.json"
    oversized = {"traps": [{"id": "TRAP-BIG", "occurrences": 5, "status": "open", "pad": "p" * 1_050_000}]}
    traps_path.write_text(json.dumps(oversized), encoding="utf-8")

    blocked_big = TelemetryExporter(rig).export_metrics_json()["governance_and_topology"]["blocked_reasons"]
    assert blocked_big["total_traps"] == 0
    assert blocked_big["recurring_candidates"] == []

    traps_path.unlink()
    real_target = rig.rig_dir / "real_traps.json"
    real_target.write_text(
        json.dumps({"traps": [{"id": "TRAP-SYM", "occurrences": 4, "status": "open"}]}),
        encoding="utf-8",
    )
    _simulate_symlink(traps_path, real_target, monkeypatch)

    blocked_sym = TelemetryExporter(rig).export_metrics_json()["governance_and_topology"]["blocked_reasons"]
    assert blocked_sym["total_traps"] == 0
    assert blocked_sym["recurring_candidates"] == []


def test_traps_malformed_occurrences_and_valid_recurring(tmp_path: Path) -> None:
    """Malformed occurrences never crash telemetry; valid recurring entries retain allowed keys."""
    rig = _init_rig(tmp_path)
    malformed_vals: list[Any] = ["abc", True, -5, None, {}, [], 3.5]
    traps: list[dict[str, Any]] = [
        {"id": f"TRAP-BAD-{idx}", "title": "Bad", "reason": "r", "trigger_pattern": "p", "status": "open", "occurrences": val}
        for idx, val in enumerate(malformed_vals)
    ]
    traps.append({"id": "TRAP-DIS", "title": "Dismissed", "reason": "r", "trigger_pattern": "p", "status": "dismissed", "occurrences": 6})
    traps.append({
        "id": "TRAP-VALID-1",
        "title": "Lock contention",
        "reason": "SQLite write lock timeout",
        "trigger_pattern": "database is locked",
        "status": "open",
        "occurrences": 4,
    })
    (rig.rig_dir / "traps.json").write_text(json.dumps({"traps": traps}), encoding="utf-8")

    exporter = TelemetryExporter(rig)
    traps_list, recurring = exporter._load_traps_summary()
    assert len(traps_list) == 9
    assert all(entry["occurrences"] == 0 for entry in traps_list[:7])
    assert len(recurring) == 1

    blocked = exporter.export_metrics_json()["governance_and_topology"]["blocked_reasons"]
    assert blocked["total_traps"] == 9
    assert blocked["recurring_candidates"] == [{
        "id": "TRAP-VALID-1",
        "title": "Lock contention",
        "reason": "SQLite write lock timeout",
        "trigger_pattern": "database is locked",
        "status": "open",
        "occurrences": 4,
    }]

    md = exporter.generate_metrics_markdown(raw=True)
    assert "TRAP-VALID-1" in md
    assert "database is locked" in md
    assert "SQLite write lock timeout" in md


def test_traps_secret_redaction_control_stripping_and_key_filtering(tmp_path: Path) -> None:
    """recurring_candidates strips fixtures/source_traces/unknown keys, controls, and redacts secrets."""
    rig = _init_rig(tmp_path)
    canaries = _synthetic_canaries()
    canary_key = "CANARY_" + "EXTRA_TRAP_KEY"
    traps = [
        {
            "id": "\x1b[31mTRAP-SEC-1\n\r\x07",
            "title": "Auth " + canaries["sk_live"],
            "reason": "Header " + canaries["bearer"],
            "trigger_pattern": canaries["ghp"],
            "status": "open",
            "occurrences": 4,
            "fixtures": [{"secret": canaries["akia"]}],
            "source_traces": ["Task TSK-1 " + canaries["sk_live"]],
            "unknown_canary": canary_key,
        },
        {
            "id": "TRAP-\x00CTL\x7f-2",
            "title": "Clean\tTitle\n",
            "reason": "Bad\x1b[0m\rReason\x07",
            "trigger_pattern": "pat\n\ttern",
            "status": "active",
            "occurrences": 3,
            "fixtures": ["drop_fixture"],
            "source_traces": ["drop_trace"],
            "mystery_key": "drop_mystery",
        },
    ]
    (rig.rig_dir / "traps.json").write_text(json.dumps({"traps": traps}), encoding="utf-8")

    exporter = TelemetryExporter(rig)
    metrics = exporter.export_metrics_json()
    md = exporter.generate_metrics_markdown(raw=True)
    cands = metrics["governance_and_topology"]["blocked_reasons"]["recurring_candidates"]
    assert len(cands) == 2
    assert cands[0]["id"] == "[31mTRAP-SEC-1"
    assert cands[0]["title"] == "<redacted>"
    assert cands[0]["reason"] == "<redacted>"
    assert cands[0]["trigger_pattern"] == "<redacted>"
    assert cands[1]["id"] == "TRAP-CTL-2"
    assert cands[1]["title"] == "CleanTitle"
    assert cands[1]["reason"] == "Bad[0mReason"
    assert cands[1]["trigger_pattern"] == "pattern"
    for cand in cands:
        assert set(cand.keys()) <= _ALLOWED_TRAP_KEYS

    forbidden = [*canaries.values(), "fixtures", "source_traces", "unknown_canary", canary_key, "mystery_key", "drop_mystery"]
    _assert_no_secrets_or_markers(json.dumps(metrics), forbidden)
    _assert_no_secrets_or_markers(md, [*forbidden, "\x1b", "\x07", "\x00", "\x7f"])
    assert "<redacted>" in md


def test_render_friction_report_json_and_markdown_sanitization() -> None:
    """render_friction_report redacts secrets, strips controls, drops extra keys, and rejects invalid ts."""
    canaries = _synthetic_canaries()
    canary_key = "CANARY_" + "FRIC_EXTRA"
    entries: list[dict[str, Any]] = [
        {"ts": "2026-12-19T08:00:00Z", "task_id": "TSK-OK", "agent": "builder-1", "stage": "review", "note": "slow test"},
        {
            "ts": "not-a-timestamp",
            "task_id": "TSK-DIRTY\n\x1b[31m\x07",
            "agent": canaries["bearer"],
            "stage": "fail\r\t\x00",
            "note": "leak=" + canaries["sk_live"],
            "extra_secret": canaries["ghp"],
            "unknown_field": canary_key,
        },
        {
            "ts": "2026-02-30",
            "task_id": "TSK-CTL\x7f",
            "agent": "agent-\n2",
            "stage": "done",
            "note": "key=" + canaries["akia"],
            "debug_blob": "drop-debug-blob",
        },
    ]

    raw_json = render_friction_report(entries, as_json=True)
    parsed = json.loads(raw_json)
    assert set(parsed.keys()) == {"total_entries", "by_task", "by_note", "entries"}
    assert parsed["total_entries"] == 3
    assert parsed["entries"][0] == entries[0]
    assert parsed["entries"][1] == {"ts": "", "task_id": "TSK-DIRTY[31m", "agent": "<redacted>", "stage": "fail", "note": "<redacted>"}
    assert parsed["entries"][2] == {"ts": "", "task_id": "TSK-CTL", "agent": "agent-2", "stage": "done", "note": "<redacted>"}
    assert parsed["by_task"] == {"TSK-CTL": 1, "TSK-DIRTY[31m": 1, "TSK-OK": 1}
    assert parsed["by_note"] == [{"note": "<redacted>", "count": 2}, {"note": "slow test", "count": 1}]

    md = render_friction_report(entries, as_json=False)
    forbidden = [*canaries.values(), "extra_secret", "unknown_field", canary_key, "debug_blob", "drop-debug-blob"]
    _assert_no_secrets_or_markers(raw_json, forbidden)
    _assert_no_secrets_or_markers(md, [*forbidden, "\x1b", "\x07", "\x00", "\x7f", "\r"])
    assert "TSK-OK" in md and "2026-12-19T08:00:00Z" in md and "slow test" in md
    assert "<redacted>" in md and "| `-` | `TSK-DIRTY[31m`" in md


def test_friction_jsonl_symlink_and_oversized_degrade_safely(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Symlinked or >1 MiB friction.jsonl degrades safely to [] in loader and press data."""
    rig = _init_rig(tmp_path)
    rig.create_task("TSK-VIS", "Visible task")
    f_path = rig.rig_dir / "friction.jsonl"

    big_line = json.dumps({"ts": "2026-12-19T08:00:00Z", "task_id": "TSK-VIS", "agent": "a", "stage": "done", "note": "x" * 1_050_000})
    f_path.write_text(big_line + "\n", encoding="utf-8")
    assert _load_friction_jsonl_safe(rig.rig_dir) == []
    with rig.get_queue_conn() as conn:
        events_big, friction_big = _load_visible_press_data(conn, rig.rig_dir, {"TSK-VIS"})
        assert "TSK-VIS" in events_big and friction_big == []

    f_path.unlink()
    real_f = rig.rig_dir / "real_friction.jsonl"
    real_f.write_text(
        json.dumps({"ts": "2026-12-19T08:00:00Z", "task_id": "TSK-VIS", "agent": "a", "stage": "done", "note": "ok"}) + "\n",
        encoding="utf-8",
    )
    _simulate_symlink(f_path, real_f, monkeypatch)
    assert _load_friction_jsonl_safe(rig.rig_dir) == []
    with rig.get_queue_conn() as conn:
        events_sym, friction_sym = _load_visible_press_data(conn, rig.rig_dir, {"TSK-VIS"})
        assert "TSK-VIS" in events_sym and friction_sym == []


def test_friction_jsonl_sanitization_cli_and_press_journal_airgap(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Secret-bearing/extra-keyed friction.jsonl redacts echoes, drops extra keys, and excludes invisible tasks."""
    rig = _init_rig(tmp_path)
    canaries = _synthetic_canaries()
    canary_meta = "CANARY_" + "EXTRA_META"
    rig.create_task("EPIC-1", "Public Epic", tags="epic", archetype="stigmerig_coordinator")
    rig.create_task("TSK-VIS", "Visible Child", parent_id="EPIC-1")
    rig.create_task("TSK-PRIV", "Private Child", parent_id="EPIC-1", tags="personal")

    rows = [
        {"ts": "2026-12-19T09:00:00Z", "task_id": "TSK-VIS", "agent": "b1", "stage": "review", "note": "clean note", "extra_meta": canary_meta},
        {"ts": "bad-ts", "task_id": "TSK-VIS", "agent": canaries["bearer"], "stage": "fail", "note": canaries["sk_live"], "extra_leak": canaries["ghp"]},
        {"ts": "2026-12-19T09:05:00Z", "task_id": "TSK-PRIV", "agent": "b2", "stage": "done", "note": "private-only-note " + canaries["akia"], "secret_priv": canaries["sk_live"]},
    ]
    (rig.rig_dir / "friction.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    capsys.readouterr()

    rc = cli.main(["--rig-dir", str(rig.rig_dir), "telemetry", "friction", "--json"])
    cli_out = capsys.readouterr().out
    assert rc == 0
    cli_data = json.loads(cli_out)
    assert cli_data["total_entries"] == 3
    for entry in cli_data["entries"]:
        assert set(entry.keys()) == _ALLOWED_FRICTION_KEYS

    forbidden = [*canaries.values(), "extra_meta", canary_meta, "extra_leak", "secret_priv"]
    _assert_no_secrets_or_markers(cli_out, forbidden)

    with rig.get_queue_conn() as conn:
        _, visible_friction = _load_visible_press_data(conn, rig.rig_dir, {"EPIC-1", "TSK-VIS"})
        assert len(visible_friction) == 2
        assert all(item["task_id"] == "TSK-VIS" for item in visible_friction)
        status, digest = build_press_payload(
            conn,
            rig.rig_dir,
            scope="journal",
            target_id="EPIC-1",
            task_filter=lambda row: "personal" not in str(row.get("tags") or ""),
        )
    assert status == 200
    assert len(digest["friction_notes"]) == 2
    for note in digest["friction_notes"]:
        assert set(note.keys()) == _ALLOWED_FRICTION_KEYS
    digest_text = json.dumps(digest)
    _assert_no_secrets_or_markers(digest_text, [*forbidden, "TSK-PRIV", "private-only-note"])
