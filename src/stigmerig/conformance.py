"""Language-neutral black-box CLI and SQLite WORM differential conformance runner."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence

__all__ = [
    "GENESIS_HASH",
    "check_claim_execution_contract_parity",
    "normalize_volatile_fields",
    "run_conformance",
    "main",
]

GENESIS_HASH: str = "0" * 64

_SHA256_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")
_VOLATILE_KEYS: frozenset[str] = frozenset({
    "created_at",
    "updated_at",
    "lease_until",
    "elapsed_ms",
})
_ULID_RE: re.Pattern[str] = re.compile(r"\b[0-9A-HJKMNP-TV-Z]{26}\b")
_AUDIT_HASH_FIELDS: tuple[str, ...] = (
    "timestamp",
    "task_id",
    "action",
    "agent",
    "verification_status",
    "payload_hash",
    "previous_hash",
)


def normalize_volatile_fields(obj: Any) -> Any:
    """Recursively normalize volatile timestamps, durations, and ULID tokens."""
    if isinstance(obj, Mapping):
        return {
            str(k): ("<VOLATILE>" if str(k) in _VOLATILE_KEYS else normalize_volatile_fields(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [normalize_volatile_fields(item) for item in obj]
    if isinstance(obj, tuple):
        return [normalize_volatile_fields(item) for item in obj]
    if isinstance(obj, str):
        return _ULID_RE.sub("<ULID>", obj)
    return obj


def _resolve_bin_cmd(bin_cmd: Sequence[str] | str | None = None) -> list[str]:
    """Resolve target StigmeRig binary command from argument, env, or Python module default."""
    raw: Sequence[str] | str | None = bin_cmd if bin_cmd is not None else os.environ.get("STIGMERIG_BIN")
    if raw is None:
        return [sys.executable, "-m", "stigmerig"]
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return [sys.executable, "-m", "stigmerig"]
        if Path(text).is_file():
            return [text]
        return shlex.split(text, posix=(os.name != "nt"))
    parts = [str(p) for p in raw if str(p).strip()]
    return parts if parts else [sys.executable, "-m", "stigmerig"]


def _build_clean_env() -> dict[str, str]:
    """Return process environment isolated from any caller STIGMERIG_ROOT."""
    env = dict(os.environ)
    env.pop("STIGMERIG_ROOT", None)
    return env


def _run_cli(
    cmd: Sequence[str],
    args: Sequence[str],
    cwd: Path,
    env: Mapping[str, str],
    timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    """Invoke target CLI subprocess without touching caller state."""
    return subprocess.run(
        [*cmd, *args],
        cwd=str(cwd),
        env=dict(env),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )


def _parse_json_stdout(proc: subprocess.CompletedProcess[str]) -> tuple[Any, str | None]:
    """Parse stdout as JSON, returning (data, error)."""
    text = (proc.stdout or "").strip()
    if not text:
        return None, f"empty stdout (rc={proc.returncode}, stderr={proc.stderr.strip()[:200]})"
    try:
        return json.loads(text), None
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON ({exc}): {text[:200]}"


def _compute_entry_hash(fields: Mapping[str, str]) -> str:
    """Compute canonical StigmeRig Tier-B WORM SHA-256 entry hash."""
    raw_header = (
        f"{fields['timestamp']}:{fields['task_id']}:{fields['action']}:"
        f"{fields['agent']}:{fields['verification_status']}:"
        f"{fields['payload_hash']}:{fields['previous_hash']}"
    )
    return hashlib.sha256(raw_header.encode("utf-8")).hexdigest()


def _check_help(cmd: Sequence[str], cwd: Path, env: Mapping[str, str]) -> str | None:
    """Case 1: --help exits 0 and mentions task and audit."""
    proc = _run_cli(cmd, ["--help"], cwd, env)
    if proc.returncode != 0:
        return f"--help exited {proc.returncode}"
    out = (proc.stdout or "").lower()
    if "task" not in out or "audit" not in out:
        return "--help output missing 'task' or 'audit'"
    return None


def _check_guide_json(cmd: Sequence[str], cwd: Path, env: Mapping[str, str]) -> str | None:
    """Case 2: guide --json exits 0 with ok, policy.high_friction_globs list, and capabilities."""
    proc = _run_cli(cmd, ["guide", "--json"], cwd, env)
    if proc.returncode != 0:
        return f"guide --json exited {proc.returncode}: {proc.stderr.strip()[:200]}"
    data, err = _parse_json_stdout(proc)
    if err is not None or not isinstance(data, dict):
        return err or "guide --json root must be an object"
    if data.get("ok") is not True:
        return f"guide --json ok={data.get('ok')!r}"
    policy = data.get("policy")
    if not isinstance(policy, dict) or not isinstance(policy.get("high_friction_globs"), list):
        return "guide --json missing list policy.high_friction_globs"
    if not policy.get("capabilities"):
        return "guide --json missing policy.capabilities"
    return None


def _run_ok_steps(
    cmd: Sequence[str],
    cwd: Path,
    env: Mapping[str, str],
    steps: Sequence[tuple[str, Sequence[str]]],
) -> str | None:
    """Run ordered CLI steps and return first non-zero failure reason."""
    for label, args in steps:
        proc = _run_cli(cmd, args, cwd, env)
        if proc.returncode != 0:
            return f"{label} exited {proc.returncode}: {proc.stderr.strip()[:200]}"
    return None


def _check_task_lifecycle_sod(cmd: Sequence[str], cwd: Path, env: Mapping[str, str]) -> str | None:
    """Case 3: full task lifecycle with distinct SoD identities plus self-approval rejection."""
    pos_err = _run_ok_steps(
        cmd,
        cwd,
        env,
        [
            ("create_pos", ["task", "create", "--id", "TSK-CONF-001", "--title", "Conformance lifecycle"]),
            ("claim_pos", ["task", "claim", "--id", "TSK-CONF-001", "--agent", "builder/agent-a"]),
            ("review_pos", ["task", "review", "--id", "TSK-CONF-001", "--agent", "builder/agent-a", "--summary", "Ready"]),
            ("approve_pos", ["task", "approve", "--id", "TSK-CONF-001", "--verifier", "verifier/agent-b"]),
        ],
    )
    if pos_err is not None:
        return pos_err
    get_proc = _run_cli(cmd, ["task", "get", "--id", "TSK-CONF-001"], cwd, env)
    if get_proc.returncode != 0:
        return f"task get exited {get_proc.returncode}: {get_proc.stderr.strip()[:200]}"
    data, err = _parse_json_stdout(get_proc)
    if err is not None or not isinstance(data, dict):
        return err or "task get root must be an object"
    norm = normalize_volatile_fields(data)
    if norm.get("status") != "done":
        return f"expected normalized status 'done', got {norm.get('status')!r}"
    neg_err = _run_ok_steps(
        cmd,
        cwd,
        env,
        [
            ("create_neg", ["task", "create", "--id", "TSK-CONF-002", "--title", "Conformance SoD reject"]),
            ("claim_neg", ["task", "claim", "--id", "TSK-CONF-002", "--agent", "builder/agent-a"]),
            ("review_neg", ["task", "review", "--id", "TSK-CONF-002", "--agent", "builder/agent-a", "--summary", "Ready"]),
        ],
    )
    if neg_err is not None:
        return neg_err
    self_app = _run_cli(cmd, ["task", "approve", "--id", "TSK-CONF-002", "--verifier", "builder/agent-a"], cwd, env)
    if self_app.returncode == 0:
        return "self-approval unexpectedly succeeded for builder/agent-a"
    return None


def _check_gate_changed_json(cmd: Sequence[str], cwd: Path, env: Mapping[str, str]) -> str | None:
    """Case 4: gate --changed --json exits 0 or emits valid JSON truth table with gates."""
    proc = _run_cli(cmd, ["gate", "--changed", "--json"], cwd, env)
    data, err = _parse_json_stdout(proc)
    if err is not None or not isinstance(data, dict):
        return err or "gate --changed --json root must be an object"
    if proc.returncode == 0:
        return None
    gates = data.get("gates")
    if isinstance(gates, (dict, list)) and bool(gates):
        return None
    return f"gate --changed --json exited {proc.returncode} without 'gates' truth table"


def _check_traps_scan_root(cmd: Sequence[str], cwd: Path, env: Mapping[str, str]) -> str | None:
    """Case 5: traps scan --root . --json exits 0 with ok=true and empty violations."""
    proc = _run_cli(cmd, ["traps", "scan", "--root", ".", "--json"], cwd, env)
    if proc.returncode != 0:
        return f"traps scan exited {proc.returncode}: {proc.stderr.strip()[:200]}"
    data, err = _parse_json_stdout(proc)
    if err is not None or not isinstance(data, dict):
        return err or "traps scan root must be an object"
    if data.get("ok") is not True:
        return f"traps scan ok={data.get('ok')!r}"
    if data.get("violations") != []:
        return f"traps scan expected violations=[], got {data.get('violations')!r}"
    return None


def _check_audit_verify_json(cmd: Sequence[str], cwd: Path, env: Mapping[str, str]) -> str | None:
    """Case 6: audit verify --json exits 0 with ok=true."""
    proc = _run_cli(cmd, ["audit", "verify", "--json"], cwd, env)
    if proc.returncode != 0:
        return f"audit verify exited {proc.returncode}: {proc.stderr.strip()[:200]}"
    data, err = _parse_json_stdout(proc)
    if err is not None or not isinstance(data, dict):
        return err or "audit verify root must be an object"
    if data.get("ok") is not True:
        return f"audit verify ok={data.get('ok')!r}"
    return None


def _verify_audit_db_rows(audit_db: Path) -> str | None:
    """Verify real SQLite audit_log rows match StigmeRig WORM SHA-256 chaining."""
    if not audit_db.is_file():
        return f"audit.db missing at {audit_db}"
    conn = sqlite3.connect(f"{audit_db.resolve().as_uri()}?mode=ro", uri=True, timeout=2.0)
    conn.row_factory = sqlite3.Row
    try:
        rows = [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()]
    finally:
        conn.close()
    if not rows:
        return "audit_log contains zero rows after lifecycle operations"
    prev_hash = GENESIS_HASH
    for idx, row in enumerate(rows):
        if row.get("previous_hash") != prev_hash:
            return f"audit row {idx + 1} previous_hash mismatch"
        expected = _compute_entry_hash(row)
        if row.get("entry_hash") != expected:
            return f"audit row {idx + 1} entry_hash mismatch"
        prev_hash = expected
    return None


def _verify_anchor_row_hash(label: str, row: Any) -> str | None:
    """Verify a single WORM anchor row contains hash fields and matches SHA-256."""
    if not isinstance(row, Mapping):
        return f"{label}: anchor row must be an object"
    for field in _AUDIT_HASH_FIELDS:
        if not isinstance(row.get(field), str):
            return f"{label}: missing string field {field}"
    expected_hash = row.get("entry_hash")
    if not isinstance(expected_hash, str) or not _SHA256_RE.fullmatch(expected_hash):
        return f"{label}: invalid entry_hash"
    if _compute_entry_hash(row) != expected_hash:
        return f"{label}: entry_hash mismatch"
    return None


def _verify_golden_vector(golden: Any) -> str | None:
    """Verify golden_vector payload hash and canonical entry hash."""
    if not isinstance(golden, Mapping):
        return "fixture missing golden_vector object"
    payload = golden.get("payload")
    if not isinstance(payload, str):
        return "golden_vector missing string payload"
    payload_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    if golden.get("payload_hash") != payload_hash:
        return "golden_vector payload_hash mismatch"
    for field in _AUDIT_HASH_FIELDS:
        if not isinstance(golden.get(field), str):
            return f"golden_vector missing string field {field}"
    if _compute_entry_hash(golden) != golden.get("expected_entry_hash"):
        return "golden_vector expected_entry_hash mismatch"
    return None


def _verify_anchor_row_list(label: str, rows: Any, unwrap_tag: bool = False) -> str | None:
    """Verify a non-empty list of anchor rows or tag_anchor entries."""
    if not isinstance(rows, list) or not rows:
        return f"fixture missing non-empty {label} list"
    for idx, item in enumerate(rows):
        if unwrap_tag:
            if not isinstance(item, Mapping):
                return f"{label}[{idx}] must be an object"
            item_label = f"{label}[{item.get('tag', idx)}]"
            row = item.get("anchor_row")
        else:
            item_label = f"{label}[{idx}]"
            row = item
        err = _verify_anchor_row_hash(item_label, row)
        if err is not None:
            return err
    return None


def _verify_worm_fixture_hashes(fixture: Mapping[str, Any]) -> str | None:
    """Verify golden vector, genesis row, version_bumped rows, and tag anchors in fixture."""
    gold_err = _verify_golden_vector(fixture.get("golden_vector"))
    if gold_err is not None:
        return gold_err
    genesis = fixture.get("genesis_row")
    if genesis is not None:
        gen_err = _verify_anchor_row_hash("genesis_row", genesis)
        if gen_err is not None:
            return gen_err
    bumped_err = _verify_anchor_row_list("version_bumped_rows", fixture.get("version_bumped_rows"))
    if bumped_err is not None:
        return bumped_err
    return _verify_anchor_row_list("tag_anchors", fixture.get("tag_anchors"), unwrap_tag=True)


def _collect_expected_anchor_rows(fixture: Mapping[str, Any]) -> list[tuple[str, Mapping[str, Any]]]:
    """Collect labeled expected audit_log rows from fixture."""
    items: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(fixture.get("genesis_row"), Mapping):
        items.append(("genesis_row", fixture["genesis_row"]))
    for idx, row in enumerate(fixture.get("version_bumped_rows", [])):
        if isinstance(row, Mapping):
            items.append((f"version_bumped_rows[{idx}]", row))
    for idx, entry in enumerate(fixture.get("tag_anchors", [])):
        if isinstance(entry, Mapping) and isinstance(entry.get("anchor_row"), Mapping):
            items.append((f"tag_anchors[{entry.get('tag', idx)}]", entry["anchor_row"]))
    return items


def _verify_live_anchor_rows(repo_audit_db: Path, fixture: Mapping[str, Any]) -> str | None:
    """Verify fixture anchor rows exist verbatim in the live repo audit_log (read-only)."""
    expected_items = _collect_expected_anchor_rows(fixture)
    row_ids = sorted({item[1].get("id") for item in expected_items if isinstance(item[1].get("id"), int)})
    if not row_ids:
        return "fixture contains no integer anchor row ids"
    placeholders = ",".join("?" for _ in row_ids)
    sql = (
        "SELECT id, timestamp, task_id, action, agent, verification_status, "
        f"payload_hash, previous_hash, entry_hash FROM audit_log WHERE id IN ({placeholders})"
    )
    conn = sqlite3.connect(f"{repo_audit_db.resolve().as_uri()}?mode=ro", uri=True, timeout=2.0)
    conn.row_factory = sqlite3.Row
    try:
        live_by_id = {int(r["id"]): dict(r) for r in conn.execute(sql, row_ids).fetchall()}
    except sqlite3.Error as exc:
        return f"live audit.db read failed: {exc}"
    finally:
        conn.close()
    for label, expected in expected_items:
        row_id = expected.get("id")
        if not isinstance(row_id, int) or row_id not in live_by_id:
            return f"{label}: id={row_id!r} missing from live audit_log"
        live = live_by_id[row_id]
        for key, val in expected.items():
            if live.get(key) != val:
                return f"{label}: id={row_id} field {key} mismatch"
    return None


def _find_native_cli(repo_root: Path) -> Path | None:
    """Locate bundled or release-built native stigmerig-cli executable."""
    exe_name = "stigmerig-cli.exe" if os.name == "nt" else "stigmerig-cli"
    candidates = (
        repo_root / "src" / "stigmerig" / "_bin" / exe_name,
        repo_root / "target" / "release" / exe_name,
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _run_audit_verify_root(
    cmd: Sequence[str],
    repo_root: Path,
    env: Mapping[str, str],
    label: str,
) -> tuple[str | None, str | None]:
    """Run audit verify --json and return (merkle_root, error)."""
    proc = _run_cli(cmd, ["audit", "verify", "--json"], repo_root, env)
    if proc.returncode != 0:
        return None, f"{label} live audit verify exited {proc.returncode}: {proc.stderr.strip()[:200]}"
    data, err = _parse_json_stdout(proc)
    if err is not None or not isinstance(data, dict) or data.get("ok") is not True:
        return None, err or f"{label} live audit verify ok={data!r}"
    root = data.get("merkle_root")
    if not isinstance(root, str) or not root:
        return None, f"{label} live audit verify missing merkle_root"
    return root, None


def _verify_cross_engine_audit(repo_root: Path) -> str | None:
    """Compare Python and native Rust audit verify --json merkle_root on live repo DB."""
    py_env = _build_clean_env()
    py_env.pop("STIGMERIG_BIN", None)
    py_env["STIGMERIG_ENGINE"] = "python"
    py_root, py_err = _run_audit_verify_root([sys.executable, "-m", "stigmerig"], repo_root, py_env, "python")
    if py_err is not None:
        return py_err
    native_bin = _find_native_cli(repo_root)
    if native_bin is None:
        return None
    rs_env = _build_clean_env()
    rs_env.pop("STIGMERIG_BIN", None)
    rs_env.pop("STIGMERIG_ENGINE", None)
    rs_root, rs_err = _run_audit_verify_root([str(native_bin)], repo_root, rs_env, "rust")
    if rs_err is not None:
        return rs_err
    if py_root != rs_root:
        return f"cross-engine merkle_root mismatch py={py_root!r} rs={rs_root!r}"
    return None


def _verify_worm_tag_anchors() -> str | None:
    """Verify v1.0.0 WORM tag anchors fixture and live repo ledger when present."""
    repo_root = Path(__file__).resolve().parents[2]
    fixture_path = repo_root / "tests" / "fixtures" / "worm_tag_anchors_v100.json"
    if not fixture_path.is_file():
        return None
    try:
        from stigmerig.safe_io import read_regular_nonlink_json

        fixture = read_regular_nonlink_json(fixture_path)
    except (OSError, ValueError) as exc:
        return f"failed to read worm_tag_anchors_v100.json: {exc}"
    if not isinstance(fixture, Mapping):
        return "worm_tag_anchors_v100.json root must be an object"
    hash_err = _verify_worm_fixture_hashes(fixture)
    if hash_err is not None:
        return hash_err
    repo_audit_db = repo_root / ".stigmerig" / "audit.db"
    if not repo_audit_db.is_file():
        return None
    live_err = _verify_live_anchor_rows(repo_audit_db, fixture)
    if live_err is not None:
        return live_err
    return _verify_cross_engine_audit(repo_root)


def _check_audit_hash_golden_vectors(cwd: Path) -> str | None:
    """Case 7: verify golden vector formula, temp-rig audit.db, and v1.0.0 tag anchors."""
    payload = "{}"
    payload_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    vector = {
        "timestamp": "2026-01-01T00:00:00Z",
        "task_id": "TSK-GOLD-001",
        "action": "task_claimed",
        "agent": "builder/agent-a",
        "verification_status": "in_progress",
        "payload_hash": payload_hash,
        "previous_hash": GENESIS_HASH,
    }
    first = _compute_entry_hash(vector)
    second = _compute_entry_hash(vector)
    if first != second or not _SHA256_RE.fullmatch(first):
        return "golden vector SHA-256 computation invalid or non-deterministic"
    raw_expected = (
        f"2026-01-01T00:00:00Z:TSK-GOLD-001:task_claimed:builder/agent-a:"
        f"in_progress:{payload_hash}:{GENESIS_HASH}"
    )
    if first != hashlib.sha256(raw_expected.encode("utf-8")).hexdigest():
        return "golden vector canonical preimage mismatch"
    temp_err = _verify_audit_db_rows(cwd / ".stigmerig" / "audit.db")
    if temp_err is not None:
        return temp_err
    return _verify_worm_tag_anchors()


def _set_rig_exec_contract(cwd: Path, value: Any) -> None:
    from stigmerig.safe_io import read_regular_nonlink_json

    rig_json = cwd / ".stigmerig" / "rig.json"
    cfg = read_regular_nonlink_json(rig_json) if rig_json.exists() else {}
    if value == "__DELETE__":
        cfg.pop("execution_contract", None)
    else:
        cfg["execution_contract"] = value
    rig_json.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def _verify_json_claim_contract(proc: subprocess.CompletedProcess[str], expect_contract: Any, label: str) -> tuple[Any, str | None]:
    data, err = _parse_json_stdout(proc)
    if err or not isinstance(data, dict):
        return None, err or f"{label} claim JSON not object"
    if expect_contract is None and "execution_contract" in data:
        return None, f"{label} claim unexpectedly emitted execution_contract"
    if expect_contract is not None and data.get("execution_contract") != expect_contract:
        return None, f"{label} claim execution_contract mismatch: {data.get('execution_contract')!r}"
    return data, None


def _compare_claim_stdout(
    py_cmd: Sequence[str], rs_cmd: Sequence[str] | None, dirs: tuple[Path, Path], base_env: Mapping[str, str],
    args: Sequence[str], expect_contract: Any,
) -> str | None:
    py_cwd, rs_cwd = dirs
    py_proc = _run_cli(py_cmd, ["task", "claim", *args], py_cwd, {**base_env, "STIGMERIG_ENGINE": "python"})
    if py_proc.returncode != 0:
        return f"python claim failed: {py_proc.stderr.strip()[:160]}"
    is_json = "--json" in args
    py_data = None
    if is_json:
        py_data, err = _verify_json_claim_contract(py_proc, expect_contract, "python")
        if err:
            return err
    if rs_cmd is None:
        return None
    rs_env = {k: v for k, v in base_env.items() if k != "STIGMERIG_BIN"} if rs_cmd == py_cmd else dict(base_env)
    rs_env["STIGMERIG_ENGINE"] = "rust"
    rs_proc = _run_cli(rs_cmd, ["task", "claim", *args], rs_cwd, rs_env)
    if rs_proc.returncode != 0:
        return f"rust claim failed: {rs_proc.stderr.strip()[:160]}"
    if is_json:
        rs_data, r_err = _verify_json_claim_contract(rs_proc, expect_contract, "rust")
        if r_err:
            return r_err
        assert py_data is not None and rs_data is not None
        return None if rs_data.get("execution_contract") == py_data.get("execution_contract") else "rust/python JSON mismatch"
    return None if rs_proc.stdout.strip() == py_proc.stdout.strip() else "rust/python claim text mismatch"


def _seed_claim_rig(py_cmd: Sequence[str], cwd: Path, env: Mapping[str, str], tid: str, cfg_val: Any) -> str | None:
    if _run_cli(py_cmd, ["init"], cwd, env).returncode != 0:
        return f"init failed for {tid}"
    if _run_cli(py_cmd, ["task", "create", "--id", tid, "--title", tid], cwd, env).returncode != 0:
        return f"create failed for {tid}"
    _set_rig_exec_contract(cwd, cfg_val)
    return None


def _check_claim_execution_contract_parity(cmd: Sequence[str], cwd: Path, env: Mapping[str, str]) -> str | None:
    """Case 8: verify Python/Rust task claim parity for execution_contract opt-in cases."""
    from stigmerig.db_templates import LAYER2_EXECUTION_CONTRACT
    from stigmerig.engine_router import resolve_rust_binary

    py_cmd = [sys.executable, "-m", "stigmerig"]
    rs_cmd = cmd if (cmd != py_cmd) else (py_cmd if resolve_rust_binary() is not None else None)
    default_list = list(LAYER2_EXECUTION_CONTRACT)
    custom = ["Verify inputs first.", "Report blockers neutrally."]
    matrix = (
        ("TSK-EC-OMIT", "__DELETE__", ["--id", "TSK-EC-OMIT", "--agent", "builder-a", "--json"], None),
        ("TSK-EC-DEF", "default", ["--id", "TSK-EC-DEF", "--agent", "builder-a", "--json"], default_list),
        ("TSK-EC-TXT", "default", ["--next", "--agent", "builder-a"], default_list),
        ("TSK-EC-CUST", custom, ["--id", "TSK-EC-CUST", "--agent", "builder-a", "--json"], custom),
    )
    for tid, cfg_val, claim_args, expected in matrix:
        with tempfile.TemporaryDirectory(prefix="stigmerig-ec-py-") as t_py, tempfile.TemporaryDirectory(prefix="stigmerig-ec-rs-") as t_rs:
            py_cwd, rs_cwd = Path(t_py), Path(t_rs)
            if err := (_seed_claim_rig(py_cmd, py_cwd, env, tid, cfg_val) or _seed_claim_rig(py_cmd, rs_cwd, env, tid, cfg_val)):
                return err
            if err := _compare_claim_stdout(py_cmd, rs_cmd, (py_cwd, rs_cwd), env, claim_args, expected):
                return f"{tid}: {err}"
    return None


def check_claim_execution_contract_parity(bin_cmd: Sequence[str] | None = None) -> dict[str, Any]:
    """Run opt-in Python/Rust task claim parity checks across execution_contract modes."""
    cmd = _resolve_bin_cmd(bin_cmd)
    env = _build_clean_env()
    err = _check_claim_execution_contract_parity(cmd, Path.cwd(), env)
    return {"ok": err is None, "error": err}


def run_conformance(
    bin_cmd: Sequence[str] | None = None,
    *,
    include_claim_parity: bool = False,
) -> dict[str, Any]:
    """Run the 7 locked black-box conformance cases (plus optional claim parity check)."""
    cmd = _resolve_bin_cmd(bin_cmd)
    env = _build_clean_env()
    failures: list[dict[str, str]] = []
    passed = 0
    with tempfile.TemporaryDirectory(prefix="stigmerig-conf-") as tmp:
        cwd = Path(tmp)
        init_proc = _run_cli(cmd, ["init"], cwd, env)
        if init_proc.returncode != 0:
            reason = f"init exited {init_proc.returncode}: {init_proc.stderr.strip()[:200]}"
            return {"ok": False, "cases_passed": 0, "failures": [{"case": "init", "reason": reason}]}
        cases: list[tuple[str, Any]] = [
            ("help", lambda: _check_help(cmd, cwd, env)),
            ("guide_json", lambda: _check_guide_json(cmd, cwd, env)),
            ("task_lifecycle_sod", lambda: _check_task_lifecycle_sod(cmd, cwd, env)),
            ("gate_changed_json", lambda: _check_gate_changed_json(cmd, cwd, env)),
            ("traps_scan_root", lambda: _check_traps_scan_root(cmd, cwd, env)),
            ("audit_verify_json", lambda: _check_audit_verify_json(cmd, cwd, env)),
            ("audit_hash_golden_vectors", lambda: _check_audit_hash_golden_vectors(cwd)),
        ]
        if include_claim_parity:
            cases.append(("claim_execution_contract_parity", lambda: _check_claim_execution_contract_parity(cmd, cwd, env)))
        for name, fn in cases:
            err = fn()
            if err is None:
                passed += 1
            else:
                failures.append({"case": name, "reason": err})
    return {"ok": len(failures) == 0, "cases_passed": passed, "failures": failures}


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint emitting conformance JSON and exit code 0 iff ok."""
    parser = argparse.ArgumentParser(description="StigmeRig black-box CLI conformance runner")
    parser.add_argument("--bin", dest="bin_cmd", default=None, help="Target stigmerig binary or command")
    parser.add_argument("--include-claim-parity", action="store_true", dest="include_claim_parity", help="Also run Python/Rust claim execution_contract parity checks")
    args = parser.parse_args(argv)
    if args.include_claim_parity:
        result = run_conformance(bin_cmd=args.bin_cmd, include_claim_parity=True)
    else:
        result = run_conformance(bin_cmd=args.bin_cmd)
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
