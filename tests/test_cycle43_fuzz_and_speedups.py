"""Hermetic unit tests and deterministic 300-case fuzz runner for Cycle 43 hardening."""

from __future__ import annotations

import json
from pathlib import Path
import random
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from stigmerig import cli_dispatch, db_helpers, nist_report, policy, traps_engine  # noqa: E402

_SUBPROCESS_URI_CHECK = (
    "import sqlite3, sys; "
    "sys.path.insert(0, sys.argv[1]); "
    "from pathlib import Path; "
    "from stigmerig.db_helpers import open_sqlite_readonly; "
    "seen = []; orig = sqlite3.connect; "
    "sqlite3.connect = lambda dsn, *a, **kw: (seen.append((str(dsn), bool(kw.get('uri')))), orig(dsn, *a, **kw))[1]; "
    "conn = open_sqlite_readonly(Path(sys.argv[2])); "
    "val = conn.execute('SELECT val FROM items').fetchone()[0]; "
    "conn.close(); "
    "assert val == 'ok', val; "
    "assert len(seen) == 1 and seen[0][0].startswith('file:///') and seen[0][1] is True, seen; "
    "assert 'urllib.request' not in sys.modules, 'urllib.request imported'; "
    "assert 'http.client' not in sys.modules, 'http.client imported'"
)


def _create_items_db(db_path: Path, value: str) -> None:
    """Create a minimal SQLite DB in DELETE mode with one items row."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA journal_mode=DELETE;")
        conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
        conn.execute("INSERT INTO items (val) VALUES (?)", (value,))
        conn.commit()
    finally:
        conn.close()


def test_open_sqlite_readonly_clean_subprocess_no_urllib_request(tmp_path: Path) -> None:
    """open_sqlite_readonly builds a valid file: URI without importing urllib.request or http.client."""
    db_path = tmp_path / "clean.db"
    _create_items_db(db_path, "ok")
    proc = subprocess.run(
        [sys.executable, "-c", _SUBPROCESS_URI_CHECK, str(SRC_DIR), str(db_path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"Subprocess failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}"


def test_open_sqlite_readonly_handles_spaces_in_windows_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """open_sqlite_readonly opens Windows paths containing spaces and enforces read-only mode."""
    db_path = tmp_path / "folder with spaces" / "sub dir (v1)" / "my audit db.sqlite"
    _create_items_db(db_path, "space-ok")
    seen_uris: list[tuple[str, bool]] = []
    orig_connect = sqlite3.connect

    def _spy(dsn: Any, *args: Any, **kwargs: Any) -> sqlite3.Connection:
        seen_uris.append((str(dsn), bool(kwargs.get("uri"))))
        return orig_connect(dsn, *args, **kwargs)

    monkeypatch.setattr(db_helpers.sqlite3, "connect", _spy)
    conn = db_helpers.open_sqlite_readonly(db_path)
    try:
        assert conn.execute("SELECT val FROM items").fetchone()[0] == "space-ok"
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("INSERT INTO items (val) VALUES ('blocked')")
    finally:
        conn.close()
    assert len(seen_uris) == 1
    assert seen_uris[0][0].startswith("file:///") and "%20" in seen_uris[0][0]
    assert seen_uris[0][1] is True


def test_load_safe_json_object_catches_deeply_nested_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """_load_safe_json_object handles 3000-deep JSON and RecursionError without crashing."""
    deep_file = tmp_path / "deep_witness.json"
    deep_file.write_text("{" * 3000, encoding="utf-8")
    assert cli_dispatch._load_safe_json_object(str(deep_file)) == (None, "invalid_witness_json")

    nested_file = tmp_path / "nested_witness.json"
    nested_file.write_text(("[" * 3000) + ("]" * 3000), encoding="utf-8")
    assert cli_dispatch._load_safe_json_object(str(nested_file)) == (None, "invalid_witness_json")

    valid_file = tmp_path / "valid_witness.json"
    valid_file.write_text('{"ok": true}', encoding="utf-8")

    def _raise_recursion(_raw: str) -> Any:
        raise RecursionError("simulated recursion depth exceeded")

    monkeypatch.setattr(cli_dispatch.json, "loads", _raise_recursion)
    assert cli_dispatch._load_safe_json_object(str(valid_file)) == (None, "invalid_witness_json")


def _fuzz_payload_bytes(rng: random.Random, idx: int, kind: str) -> bytes:
    """Generate deterministic malformed bytes, deep JSON, or type-confused domain payloads."""
    mode = idx % 6
    if mode == 0:
        return bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 96)))
    if mode == 1:
        return rng.choice([b"", b"   \n\t", b"\xff\xfe\xfd{}", b'{"broken": [1, 2'])
    if mode == 2:
        token = rng.choice(["{", "[", '{"a":'])
        suffix = "}" * 3000 if token == '{"a":' else ""
        return (token * 3000 + ("1" if suffix else "") + suffix).encode("utf-8")
    if mode == 3:
        prim = rng.choice([None, True, False, 0, -42, 3.14, "scalar", [1, "x", None], []])
        return json.dumps(prim).encode("utf-8")
    if mode == 4:
        vals: list[Any] = [None, True, False, -1, 0, 999999, "bad", [], ["x", 1], {"k": "v"}]
        keys = ["version", "traps", "policy_chain", "floor_sha256", "audit_chain", "receipt_type", "extra"]
        obj = {k: rng.choice(vals) for k in rng.sample(keys, k=rng.randint(0, 5))}
        return json.dumps(obj).encode("utf-8")
    return _domain_fuzz_bytes(rng, kind)


def _domain_fuzz_bytes(rng: random.Random, kind: str) -> bytes:
    """Generate domain-specific type-confused JSON objects for witness, policy lock, or traps."""
    weird: list[Any] = [None, True, False, -1, 0, 5, "x", [], ["\x00"], {"nested": 1}]
    if kind == "witness":
        doc: dict[str, Any] = {
            "receipt_type": rng.choice(["stigmerig.audit.witness.v1", None, 123]),
            "audit_chain": rng.choice([None, [], {"entries": rng.choice(weird), "ok": rng.choice(weird)}]),
        }
    elif kind == "policy":
        doc = {
            "floor_sha256": rng.choice(["a" * 64, "bad", None, 123, []]),
            "policy_chain": rng.choice([None, [], ["missing_layer.json"], ["\x00"], 42]),
            "escalation_policy": rng.choice([None, [], {"approval_threshold": rng.choice(weird)}]),
            "team_members": rng.choice([None, [], {"team:core": rng.choice(weird)}, {"bad": ["u1"]}]),
        }
    else:
        trap_item = rng.choice([None, 123, "bad", {"id": rng.choice(weird), "status": "promoted", "trigger_pattern": rng.choice(["(a+)+$", "[unclosed", None, 9])}])
        doc = {"version": rng.choice(weird), "traps": rng.choice([None, "bad", 123, [trap_item]])}
    return json.dumps(doc).encode("utf-8")


def _fuzz_discover_local_witness(rng: random.Random, rig_dir: Path, count: int) -> None:
    """Run count deterministic mutations against nist_report._discover_local_witness."""
    wpath = rig_dir / "audit_witness.json"
    for idx in range(count):
        if idx % 20 == 0:
            wpath.unlink(missing_ok=True)
        else:
            wpath.write_bytes(_fuzz_payload_bytes(rng, idx, "witness"))
        res = nist_report._discover_local_witness(rig_dir)
        assert isinstance(res, tuple) and len(res) == 3
        assert res[0] is None or isinstance(res[0], dict)
        assert isinstance(res[1], str)
        assert res[2] is None or isinstance(res[2], str)


def _fuzz_check_policy_lock_file(rng: random.Random, rig_dir: Path, count: int) -> None:
    """Run count deterministic mutations against policy._check_policy_lock_file."""
    lock_path = rig_dir / "policy.lock.json"
    for idx in range(count):
        if idx % 20 == 0:
            lock_path.unlink(missing_ok=True)
        else:
            lock_path.write_bytes(_fuzz_payload_bytes(rng, idx, "policy"))
        issues: list[dict[str, str]] = []
        policy._check_policy_lock_file(rig_dir, issues)
        assert all(isinstance(item, dict) for item in issues)


def _fuzz_traps_registry(rng: random.Random, reg_path: Path, count: int) -> None:
    """Run count deterministic mutations against _read_registry_unlocked and load_promoted_traps."""
    for idx in range(count):
        reg_path.write_bytes(_fuzz_payload_bytes(rng, idx, "traps"))
        try:
            reg = traps_engine._read_registry_unlocked(reg_path)
            assert isinstance(reg, dict)
            assert isinstance(reg.get("traps"), list)
        except (ValueError, UnicodeDecodeError):
            pass
        loaded = traps_engine.load_promoted_traps(reg_path, include_candidates=bool(idx % 2))
        assert isinstance(loaded, list)
        assert all(isinstance(entry, dict) for entry in loaded)


def test_deterministic_300_case_fuzz_runner(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run 300 deterministic seeded cases across witness discovery, policy lock, and traps registry."""
    for var in ("STIGMERIG_POLICY_CHAIN", "STIGMERIG_ORG_POLICY", "STIGMERIG_TEAM_POLICY"):
        monkeypatch.delenv(var, raising=False)
    rng = random.Random(2026121943)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        rig_dir = root / ".stigmerig"
        rig_dir.mkdir(parents=True)
        _fuzz_discover_local_witness(rng, rig_dir, 100)
        _fuzz_check_policy_lock_file(rng, rig_dir, 100)
        _fuzz_traps_registry(rng, rig_dir / "traps.json", 100)
