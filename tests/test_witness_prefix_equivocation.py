"""Red-first tests for fail-closed witness prefix verification and policy_digest binding."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig.db import StigmeRigDB  # noqa: E402
from stigmerig.db_helpers import GENESIS_HASH  # noqa: E402
from stigmerig.nist_report import build_audit_witness, verify_audit_witness  # noqa: E402


def _init_rig_with_entries(rig_dir: Path, count: int, prefix: str = "TSK") -> StigmeRigDB:
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    for i in range(count):
        rig.log_audit(f"{prefix}-{i}", "step", "agent-a", "verified", payload=f"p-{prefix}-{i}")
    return rig


def test_witness_genuine_append_prefix_verified(tmp_path: Path) -> None:
    """Appending new entries after witness creation passes with prefix_only=True."""
    rig = _init_rig_with_entries(tmp_path / "app" / ".stigmerig", 3, prefix="GEN")
    witness = build_audit_witness(rig.rig_dir)
    assert witness["audit_chain"]["entries"] == 3

    rig.log_audit("GEN-3", "step", "agent-a", "verified", payload="extra")
    res = verify_audit_witness(rig.rig_dir, witness)
    assert res["ok"] is True
    assert res["prefix_only"] is True
    assert res["entries"] == 3
    assert res["live_entries"] == 4


def test_witness_prefix_equivocation_attack_fails_closed(tmp_path: Path) -> None:
    """Rewriting audit.db with a valid alternate chain of N+1 entries MUST fail verification."""
    rig_orig = _init_rig_with_entries(tmp_path / "orig" / ".stigmerig", 3, prefix="ORIG")
    witness = build_audit_witness(rig_orig.rig_dir)
    assert witness["audit_chain"]["entries"] == 3

    # Build a completely different, internally valid 4-entry audit.db and swap it in.
    rig_alt = _init_rig_with_entries(tmp_path / "alt" / ".stigmerig", 4, prefix="FORGED")
    alt_bytes = (rig_alt.rig_dir / "audit.db").read_bytes()
    (rig_orig.rig_dir / "audit.db").write_bytes(alt_bytes)
    for suffix in ("-wal", "-shm"):
        sidecar = rig_orig.rig_dir / f"audit.db{suffix}"
        if sidecar.exists():
            sidecar.unlink()

    res = verify_audit_witness(rig_orig.rig_dir, witness)
    assert res["ok"] is False
    assert "prefix" in res["message"].lower() or "mismatch" in res["message"].lower()


def test_witness_zero_entry_with_appends_passes(tmp_path: Path) -> None:
    """A zero-entry witness anchored to GENESIS_HASH verifies when live entries are appended."""
    rig = _init_rig_with_entries(tmp_path / "zero" / ".stigmerig", 0)
    witness = build_audit_witness(rig.rig_dir)
    assert witness["audit_chain"]["entries"] == 0
    assert witness["audit_chain"]["merkle_root"] == GENESIS_HASH

    rig.log_audit("Z-1", "step", "agent-a", "verified", payload="after")
    res = verify_audit_witness(rig.rig_dir, witness)
    assert res["ok"] is True
    assert res["prefix_only"] is True


def test_witness_policy_digest_binding_and_tamper_detection(tmp_path: Path) -> None:
    """build_audit_witness binds rig.json and policy.lock.json digests; tampering fails closed."""
    rig = _init_rig_with_entries(tmp_path / "pol" / ".stigmerig", 2, prefix="POL")
    rig_json = rig.rig_dir / "rig.json"
    rig_bytes = json.dumps({"schema_version": "1.0", "enforce_code_health": True}).encode("utf-8")
    rig_json.write_bytes(rig_bytes)

    lock_json = rig.rig_dir / "policy.lock.json"
    fake_floor = "a" * 64
    lock_json.write_text(json.dumps({"floor_sha256": fake_floor}), encoding="utf-8")

    witness = build_audit_witness(rig.rig_dir)
    assert len(json.dumps(witness).encode("utf-8")) < 8192
    pd = witness["policy_digest"]
    assert pd["rig_json_sha256"] == hashlib.sha256(rig_bytes).hexdigest()
    assert pd["policy_lock_floor_sha256"] == fake_floor

    assert verify_audit_witness(rig.rig_dir, witness)["ok"] is True

    # Mutate rig.json -> fail closed.
    rig_json.write_text(json.dumps({"schema_version": "1.0", "enforce_code_health": False}), encoding="utf-8")
    res_rig = verify_audit_witness(rig.rig_dir, witness)
    assert res_rig["ok"] is False
    assert "policy" in res_rig["message"].lower()

    # Restore rig.json, mutate policy.lock.json -> fail closed.
    rig_json.write_bytes(rig_bytes)
    lock_json.write_text(json.dumps({"floor_sha256": "b" * 64}), encoding="utf-8")
    res_lock = verify_audit_witness(rig.rig_dir, witness)
    assert res_lock["ok"] is False
    assert "policy" in res_lock["message"].lower()


def test_witness_legacy_v1_without_policy_digest_remains_valid(tmp_path: Path) -> None:
    """Legacy v1 witnesses without policy_digest continue to verify even when rig.json exists."""
    rig = _init_rig_with_entries(tmp_path / "leg" / ".stigmerig", 2, prefix="LEG")
    (rig.rig_dir / "rig.json").write_text(json.dumps({"schema_version": "1.0"}), encoding="utf-8")
    witness = build_audit_witness(rig.rig_dir)
    witness.pop("policy_digest", None)

    res = verify_audit_witness(rig.rig_dir, witness)
    assert res["ok"] is True
