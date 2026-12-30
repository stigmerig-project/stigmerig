"""Red-first tests for `reference_digest.json` verification, CLI, and completion gates."""

from __future__ import annotations

import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
from unittest import mock

import pytest

from stigmerig import cli
from stigmerig.db import StigmeRigDB

FIXTURE_DIGEST = Path(__file__).parent / "fixtures" / "references" / "uisp_design_center" / "reference_digest.json"
FIXED_NOW = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
PNG_BYTES = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake-png-bytes"
JPEG_BYTES = b"\xff\xd8\xff\xe0\x00\x10JFIFfake-jpeg-bytes"
WEBP_BYTES = b"RIFF\x18\x00\x00\x00WEBPfake-webp-bytes"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_shot(folder: Path, name: str, data: bytes = PNG_BYTES, label: str = "default") -> dict:
    target = folder / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    return {"path": name, "state_label": label, "bytes": len(data), "sha256": _sha(data)}


def _base_digest(screenshots: list[dict], **overrides) -> dict:
    doc = {
        "schema_version": 1,
        "slug": "sample_ui",
        "source_url": "https://example.com/app",
        "captured_at": "2026-12-29T12:00:00Z",
        "capture_method": "playwright_mcp",
        "status": "CAPTURED",
        "screenshots": screenshots,
        "measured_proportions": {"canvas_pct": 90},
        "adopted_patterns": ["full-bleed canvas"],
        "intentional_divergences": ["dark theme"],
    }
    doc.update(overrides)
    return doc


def _write_digest(folder: Path, doc: dict) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    digest_path = folder / "reference_digest.json"
    digest_path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return digest_path


def _verify(digest_path: Path, **kwargs):
    from stigmerig.traps_references import ReferenceVerifyOptions, verify_reference_digest

    opts = ReferenceVerifyOptions(
        max_age_days=kwargs.pop("max_age_days", 90),
        strict_ttl=kwargs.pop("strict_ttl", False),
        manifest_only=kwargs.pop("manifest_only", False),
        shared_cache_dir=kwargs.pop("shared_cache_dir", None),
        stop_root=kwargs.pop("stop_root", digest_path.parent),
        now=kwargs.pop("now", FIXED_NOW),
    )
    return verify_reference_digest(digest_path, options=opts)


def _init_rig_with_policy(tmp_path: Path, ref_cfg: dict) -> tuple[Path, StigmeRigDB]:
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir, workspace_root=tmp_path)
    rig.init_rig(scaffold_icm=False)
    rig_json = rig_dir / "rig.json"
    if rig_json.exists():
        cfg = json.loads(rig_json.read_text(encoding="utf-8"))
    else:
        from stigmerig.db_templates import DEFAULT_RIG_JSON_TEMPLATE
        cfg = json.loads(DEFAULT_RIG_JSON_TEMPLATE)
    cfg["reference_evidence"] = ref_cfg
    rig_json.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    return rig_dir, rig


def test_fixture_manifest_only_passes_with_injected_now() -> None:
    res = _verify(FIXTURE_DIGEST, manifest_only=True, stop_root=FIXTURE_DIGEST.parents[3])
    assert res["ok"] is True
    assert res["status"] == "CAPTURED"
    assert res["verified_files"] == 5
    assert res["expired"] is False
    assert res["errors"] == []


def test_valid_captured_digest_full_mode(tmp_path: Path) -> None:
    shot = _write_shot(tmp_path, "01_home.png", PNG_BYTES, "home")
    shot2 = _write_shot(tmp_path, "02_detail.jpg", JPEG_BYTES, "detail")
    shot3 = _write_shot(tmp_path, "03_modal.webp", WEBP_BYTES, "modal")
    p = _write_digest(tmp_path, _base_digest([shot, shot2, shot3]))
    res = _verify(p)
    assert res["ok"] is True
    assert res["verified_files"] == 3
    assert res["requires_human_ack"] is False


@pytest.mark.parametrize("bad_override", [
    {"schema_version": 2},
    {"source_url": "ftp://example.com/file"},
    {"status": "UNKNOWN"},
    {"capture_method": "memory"},
    {"captured_at": "2026-12-29T12:00:00"},  # naive timestamp
    {"captured_at": "not-a-date"},
    {"captured_at": (FIXED_NOW + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")},
    {"capture_method": "human_supplied"},  # missing supplied_by
])
def test_schema_and_enum_failures(tmp_path: Path, bad_override: dict) -> None:
    shot = _write_shot(tmp_path, "01.png")
    p = _write_digest(tmp_path, _base_digest([shot], **bad_override))
    res = _verify(p)
    assert res["ok"] is False
    assert res["errors"]


def test_human_supplied_passes_with_supplied_by(tmp_path: Path) -> None:
    shot = _write_shot(tmp_path, "01.png")
    p = _write_digest(tmp_path, _base_digest([shot], capture_method="human_supplied", supplied_by="operator"))
    assert _verify(p)["ok"] is True


def test_missing_mismatch_zero_byte_and_magic_bytes(tmp_path: Path) -> None:
    shot = _write_shot(tmp_path, "01.png", PNG_BYTES)
    missing = _write_digest(tmp_path, _base_digest([{**shot, "path": "missing.png"}]))
    assert _verify(missing)["ok"] is False

    mismatch = _write_digest(tmp_path, _base_digest([{**shot, "sha256": "0" * 64}]))
    assert _verify(mismatch)["ok"] is False

    size_bad = _write_digest(tmp_path, _base_digest([{**shot, "bytes": shot["bytes"] + 1}]))
    assert _verify(size_bad)["ok"] is False

    zero = _write_shot(tmp_path, "zero.png", b"")
    assert _verify(_write_digest(tmp_path, _base_digest([zero])))["ok"] is False

    non_img = _write_shot(tmp_path, "text.png", b"not actually an image file")
    assert _verify(_write_digest(tmp_path, _base_digest([non_img])))["ok"] is False


def test_duplicate_path_or_sha_rejected(tmp_path: Path) -> None:
    s1 = _write_shot(tmp_path, "01.png", PNG_BYTES)
    s2 = _write_shot(tmp_path, "02.png", PNG_BYTES)
    assert _verify(_write_digest(tmp_path, _base_digest([s1, s1])))["ok"] is False
    assert _verify(_write_digest(tmp_path, _base_digest([s1, s2])))["ok"] is False


@pytest.mark.parametrize("bad_rel", [
    "../escape.png",
    "/etc/passwd",
    "C:/Windows/win.ini",
    "\\\\server\\share\\img.png",
    "//server/share/img.png",
])
def test_pre_resolve_path_confinement(tmp_path: Path, bad_rel: str) -> None:
    entry = {"path": bad_rel, "state_label": "bad", "bytes": 16, "sha256": "a" * 64}
    p = _write_digest(tmp_path, _base_digest([entry]))
    res = _verify(p)
    assert res["ok"] is False
    assert res["errors"]


def test_reparse_and_sentinel_rejected(tmp_path: Path) -> None:
    shot = _write_shot(tmp_path, "01.png")
    p = _write_digest(tmp_path, _base_digest([shot]))
    with mock.patch("stigmerig.traps_references.is_reparse_or_junction", return_value=True):
        assert _verify(p)["ok"] is False

    sentinel_dir = tmp_path / "guarded"
    sentinel_dir.mkdir()
    (sentinel_dir / "DO_NOT_READ_UNLESS_REQUESTED.md").write_text("stop", encoding="utf-8")
    sp = _write_digest(sentinel_dir, _base_digest([_write_shot(sentinel_dir, "01.png")]))
    assert _verify(sp, stop_root=tmp_path)["ok"] is False


def test_gated_anti_gaming_rules(tmp_path: Path) -> None:
    shot = _write_shot(tmp_path, "gate.png")
    note = "Authentication screen prevented unauthenticated access to target."
    ok_status = _write_digest(tmp_path, _base_digest([shot], status="GATED_LOGIN", blocker_note=note, http_status=401))
    assert _verify(ok_status)["ok"] is True

    ok_url = _write_digest(
        tmp_path,
        _base_digest([shot], status="GATED_CAPTCHA", blocker_note=note, final_url="https://example.com/challenge"),
    )
    assert _verify(ok_url)["ok"] is True

    bad_200 = _write_digest(
        tmp_path,
        _base_digest([shot], status="GATED_LOGIN", blocker_note=note, http_status=200, final_url="https://example.com/app"),
    )
    assert _verify(bad_200)["ok"] is False

    no_shot = _write_digest(tmp_path, _base_digest([], status="GATED_LOGIN", blocker_note=note, http_status=403))
    assert _verify(no_shot)["ok"] is False


def test_offline_unavailable_rules(tmp_path: Path) -> None:
    note = "Network resolution failed during offline capture attempt."
    ok_doc = _base_digest(
        [],
        status="OFFLINE_UNAVAILABLE",
        blocker_note=note,
        probe_error="DNS_FAIL",
        probed_at="2026-12-30T11:00:00Z",
    )
    res = _verify(_write_digest(tmp_path, ok_doc))
    assert res["ok"] is True
    assert res["requires_human_ack"] is True

    no_probed = _base_digest([], status="OFFLINE_UNAVAILABLE", blocker_note=note, probe_error="TIMEOUT")
    assert _verify(_write_digest(tmp_path, no_probed))["ok"] is False

    bad_err = _base_digest(
        [],
        status="OFFLINE_UNAVAILABLE",
        blocker_note=note,
        probe_error="NOPE",
        probed_at="2026-12-30T11:00:00Z",
    )
    assert _verify(_write_digest(tmp_path, bad_err))["ok"] is False


def test_ttl_warning_and_strict_mode(tmp_path: Path) -> None:
    shot = _write_shot(tmp_path, "01.png")
    old_ts = (FIXED_NOW - timedelta(days=91)).isoformat().replace("+00:00", "Z")
    p = _write_digest(tmp_path, _base_digest([shot], captured_at=old_ts))
    warn_res = _verify(p, max_age_days=90, strict_ttl=False)
    assert warn_res["ok"] is True
    assert warn_res["expired"] is True

    strict_res = _verify(p, max_age_days=90, strict_ttl=True)
    assert strict_res["ok"] is False
    assert strict_res["expired"] is True


def test_shared_cache_dir_opt_in_and_link_rejection(tmp_path: Path) -> None:
    cache_dir = tmp_path / "shared_cache"
    digest_dir = tmp_path / "digest"
    digest_dir.mkdir()
    shot = _write_shot(cache_dir, "cached.png", PNG_BYTES)
    p = _write_digest(digest_dir, _base_digest([shot]))

    assert _verify(p, stop_root=tmp_path)["ok"] is False
    assert _verify(p, shared_cache_dir=cache_dir, stop_root=tmp_path)["ok"] is True

    with mock.patch("stigmerig.traps_references.is_reparse_or_junction", side_effect=lambda x: Path(x) == cache_dir):
        assert _verify(p, shared_cache_dir=cache_dir, stop_root=tmp_path)["ok"] is False


def test_cli_verify_references_and_ci_manifest_only(tmp_path: Path) -> None:
    rig_dir, _ = _init_rig_with_policy(tmp_path, {"enforce": False, "ci_manifest_only": True, "ttl_days": 90})
    shot = _write_shot(tmp_path / "refs", "01.png")
    digest_path = _write_digest(tmp_path / "refs", _base_digest([shot]))
    (tmp_path / "refs" / "01.png").unlink()

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli.main([
            "--rig-dir", str(rig_dir),
            "traps", "verify-references", "--file", str(digest_path), "--manifest-only", "--json",
        ])
    assert rc == 0
    assert json.loads(buf.getvalue())["ok"] is True

    buf_ci = io.StringIO()
    with mock.patch.dict(os.environ, {"CI": "true"}), contextlib.redirect_stdout(buf_ci):
        rc_ci = cli.main([
            "--rig-dir", str(rig_dir),
            "traps", "verify-references", "--file", str(digest_path), "--json",
        ])
    assert rc_ci == 0

    buf_local = io.StringIO()
    with mock.patch.dict(os.environ, {"CI": ""}), contextlib.redirect_stdout(buf_local):
        rc_local = cli.main([
            "--rig-dir", str(rig_dir),
            "traps", "verify-references", "--file", str(digest_path), "--json",
        ])
    assert rc_local == 1


def test_task_done_and_task_approve_enforce_flag_gates(tmp_path: Path) -> None:
    # enforce: false is a no-op even on ui-reference tasks
    _, rig_off = _init_rig_with_policy(tmp_path / "off", {"enforce": False, "required_tags": ["ui-reference"]})
    rig_off.create_task("TASK-100", "UI task off", tags="ui-reference")
    assert rig_off.claim_task("TASK-100", "builder-a")
    ok_off, _ = rig_off.complete_task("TASK-100", "builder-a", verifier="verifier-b")
    assert ok_off is True

    # enforce: true blocks both task done and review+approve without valid full-mode digest
    _, rig_on = _init_rig_with_policy(
        tmp_path / "on",
        {"enforce": True, "required_tags": ["ui-reference"], "ci_manifest_only": True, "ttl_days": 90},
    )
    rig_on.create_task("TASK-101", "UI task on", tags="ui-reference")
    assert rig_on.claim_task("TASK-101", "builder-a")
    with pytest.raises(ValueError, match="reference_digest"):
        rig_on.complete_task("TASK-101", "builder-a", verifier="verifier-b")

    # CI=true must NOT downgrade completion gate to manifest-only
    shot_dir = tmp_path / "on" / "refs"
    shot = _write_shot(shot_dir, "01.png")
    digest_path = _write_digest(shot_dir, _base_digest([shot], captured_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")))
    (shot_dir / "01.png").unlink()
    with mock.patch.dict(os.environ, {"CI": "true"}):
        with pytest.raises(ValueError, match="reference_digest"):
            rig_on.complete_task("TASK-101", "builder-a", verifier="verifier-b", evidence_paths=[str(digest_path)])

    # Restore PNG -> passes task done
    (shot_dir / "01.png").write_bytes(PNG_BYTES)
    ok_done, _ = rig_on.complete_task("TASK-101", "builder-a", verifier="verifier-b", evidence_paths=[str(digest_path)])
    assert ok_done is True

    # review + approve path also enforces reference digest
    rig_on.create_task("TASK-102", "UI task approve", tags="ui-reference")
    assert rig_on.claim_task("TASK-102", "builder-a")
    assert rig_on.submit_for_review("TASK-102", "builder-a", "ready")[0] is True
    with pytest.raises(ValueError, match="reference_digest"):
        rig_on.approve_review("TASK-102", "verifier-b")


def test_task_done_and_approve_offline_requires_human_ack(tmp_path: Path) -> None:
    _, rig = _init_rig_with_policy(tmp_path, {"enforce": True, "required_tags": ["ui-reference"], "ttl_days": 90})
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    offline_doc = _base_digest(
        [],
        status="OFFLINE_UNAVAILABLE",
        captured_at=now_iso,
        blocker_note="Network resolution failed during offline capture attempt.",
        probe_error="ENV_OFFLINE",
        probed_at=now_iso,
    )
    digest_path = _write_digest(tmp_path / "refs", offline_doc)
    rig.create_task("TASK-201", "Offline UI task", tags="ui-reference")
    assert rig.claim_task("TASK-201", "builder-a")

    with pytest.raises(PermissionError, match="human:"):
        rig.complete_task("TASK-201", "builder-a", verifier="verifier-b", evidence_paths=[str(digest_path)])

    assert rig.submit_for_review("TASK-201", "builder-a", "offline blocked", evidence_paths=[str(digest_path)])[0] is True
    with pytest.raises(PermissionError, match="human:"):
        rig.approve_review("TASK-201", "verifier-b")

    ok_human, _ = rig.approve_review("TASK-201", "human:operator")
    assert ok_human is True
