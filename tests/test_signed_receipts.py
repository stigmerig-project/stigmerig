"""Contract tests for detached Ed25519 receipts, Option 1b fallback verifier, witness, and CLI."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

import pytest

from stigmerig.db import StigmeRigDB

GOLDEN_FILE = Path(__file__).resolve().parent / "data" / "receipt_golden_v022.json"


def _has_native_receipt_exports() -> bool:
    try:
        import stigmerig._stigmerig_rust as r  # type: ignore[import-not-found]
        return hasattr(r, "sign_receipt_json") and hasattr(r, "verify_receipt_json")
    except ImportError:
        return False


def _load_golden() -> dict[str, Any]:
    return json.loads(GOLDEN_FILE.read_text(encoding="utf-8"))


def _init_rig(tmp_path: Path, trusted_keys: dict[str, str] | None = None) -> tuple[Path, Path]:
    repo = tmp_path / "repo"
    rig_dir = repo / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig()
    rig.log_audit("TSK-RCPT-1", "task_approved", "verifier/b", "verified", '{"ok":true}')
    cfg: dict[str, Any] = {"mcp": {"audit_rbac": True}}
    if trusted_keys is not None:
        cfg["receipts"] = {"trusted_public_keys": trusted_keys}
    (rig_dir / "rig.json").write_text(json.dumps(cfg), encoding="utf-8")
    return repo, rig_dir


def test_python_stdlib_rfc8032_verifier_golden_and_noncanonical() -> None:
    from stigmerig.ed25519_verify import verify_ed25519_strict

    g = _load_golden()
    pub = base64.b64decode(g["public_key_b64"])
    sig = base64.b64decode(g["signature"])
    canonical_json = json.dumps(g["payload"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    preimage = b"STIGMERIG-RECEIPT-V1\x00" + canonical_json.encode("utf-8")
    assert verify_ed25519_strict(pub, preimage, sig) is True

    # Non-canonical S >= L must be rejected.
    bad_sig = bytearray(sig)
    bad_sig[-1] = 0xFF
    assert verify_ed25519_strict(pub, preimage, bytes(bad_sig)) is False

    # Wrong message must be rejected.
    assert verify_ed25519_strict(pub, preimage + b"x", sig) is False


@pytest.mark.skipif(not _has_native_receipt_exports(), reason="native Ed25519 wheel required for signing")
def test_receipt_export_verify_tamper_and_untrusted_key(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from stigmerig.db_audit import export_signed_receipt, verify_signed_receipt

    g = _load_golden()
    monkeypatch.setenv("STIGMERIG_RECEIPT_KEY_B64", g["seed_b64"])
    _repo, rig_dir = _init_rig(tmp_path, trusted_keys={g["key_id"]: g["public_key_b64"]})

    out_path = rig_dir / "receipts" / "1.receipt.json"
    receipt = export_signed_receipt(rig_dir, 1, out_path=out_path)
    assert out_path.is_file()
    assert receipt["key_id"] == g["key_id"]
    assert "seed" not in json.dumps(receipt).lower()

    ok = verify_signed_receipt(out_path, rig_dir=rig_dir)
    assert ok["ok"] is True

    # Untrusted key_id must fail with RECEIPT_UNTRUSTED_KEY.
    untrusted = verify_signed_receipt(out_path, trusted_keys={})
    assert untrusted["ok"] is False
    assert untrusted["code"] == "RECEIPT_UNTRUSTED_KEY"

    # Tampered payload must fail verification.
    tampered_path = tmp_path / "tampered.receipt.json"
    tampered = json.loads(out_path.read_text(encoding="utf-8"))
    tampered["payload"]["task_id"] = "TSK-TAMPERED"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    bad = verify_signed_receipt(tampered_path, rig_dir=rig_dir)
    assert bad["ok"] is False


def test_receipt_export_without_wheel_raises_native_required(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from stigmerig import db_audit

    g = _load_golden()
    _repo, rig_dir = _init_rig(tmp_path, trusted_keys={g["key_id"]: g["public_key_b64"]})
    monkeypatch.setattr(db_audit, "_load_rust_receipt_module", lambda: None)

    with pytest.raises(db_audit.NativeRequiredError) as exc_info:
        db_audit.export_signed_receipt(rig_dir, 1)
    assert exc_info.value.code == "ED25519_NATIVE_REQUIRED"


def test_receipt_fallback_verify_without_wheel_succeeds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from stigmerig import db_audit

    g = _load_golden()
    receipt_path = tmp_path / "golden.receipt.json"
    envelope = {
        "schema_version": 1,
        "key_id": g["key_id"],
        "public_key_b64": g["public_key_b64"],
        "signature": g["signature"],
        "payload": g["payload"],
    }
    receipt_path.write_text(json.dumps(envelope), encoding="utf-8")
    monkeypatch.setattr(db_audit, "_load_rust_receipt_module", lambda: None)

    res = db_audit.verify_signed_receipt(receipt_path, trusted_keys={g["key_id"]: g["public_key_b64"]})
    assert res["ok"] is True

    untrusted = db_audit.verify_signed_receipt(receipt_path, trusted_keys={})
    assert untrusted["ok"] is False
    assert untrusted["code"] == "RECEIPT_UNTRUSTED_KEY"


@pytest.mark.skipif(not _has_native_receipt_exports(), reason="native Ed25519 wheel required for signing")
def test_witness_ed25519_receipt_anchor_verifies(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from stigmerig.db_audit import export_signed_receipt
    from stigmerig.nist_report import build_audit_witness, verify_audit_witness

    g = _load_golden()
    monkeypatch.setenv("STIGMERIG_RECEIPT_KEY_B64", g["seed_b64"])
    repo, rig_dir = _init_rig(tmp_path, trusted_keys={g["key_id"]: g["public_key_b64"]})
    receipt_path = rig_dir / "receipts" / "1.receipt.json"
    rcpt = export_signed_receipt(rig_dir, 1, out_path=receipt_path)

    witness = build_audit_witness(rig_dir)
    witness["anchor"] = {
        "kind": "ed25519_receipt",
        "type": "ed25519_receipt",
        "receipt_path": ".stigmerig/receipts/1.receipt.json",
        "key_id": rcpt["key_id"],
        "public_key_b64": rcpt["public_key_b64"],
        "entry_hash": rcpt["payload"]["entry_hash"],
    }
    res = verify_audit_witness(rig_dir, witness)
    assert res["ok"] is True, res
    assert res["anchor_verified"] is True


@pytest.mark.skipif(not _has_native_receipt_exports(), reason="native Ed25519 wheel required for signing")
def test_cli_audit_receipt_and_verify_flags(tmp_path: Path) -> None:
    g = _load_golden()
    repo, rig_dir = _init_rig(tmp_path, trusted_keys={})
    out_file = tmp_path / "out.receipt.json"
    env = {**os.environ, "STIGMERIG_RECEIPT_KEY_B64": g["seed_b64"]}

    sign_proc = subprocess.run(
        [sys.executable, "-m", "stigmerig", "--rig-dir", str(rig_dir), "audit", "receipt", "--entry-id", "1", "--out", str(out_file), "--json"],
        cwd=str(repo), env=env, capture_output=True, text=True, check=False,
    )
    assert sign_proc.returncode == 0, sign_proc.stderr

    # Untrusted by default (empty trusted_public_keys).
    fail_proc = subprocess.run(
        [sys.executable, "-m", "stigmerig", "--rig-dir", str(rig_dir), "audit", "verify", "--receipt", str(out_file), "--json"],
        cwd=str(repo), env=env, capture_output=True, text=True, check=False,
    )
    assert fail_proc.returncode == 1
    assert "RECEIPT_UNTRUSTED_KEY" in fail_proc.stdout

    # Explicit --public-key override passes.
    ok_proc = subprocess.run(
        [sys.executable, "-m", "stigmerig", "--rig-dir", str(rig_dir), "audit", "verify", "--receipt", str(out_file), "--public-key", g["public_key_b64"], "--json"],
        cwd=str(repo), env=env, capture_output=True, text=True, check=False,
    )
    assert ok_proc.returncode == 0, ok_proc.stdout
