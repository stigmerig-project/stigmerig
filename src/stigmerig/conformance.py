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
    "normalize_volatile_fields",
    "run_conformance",
    "run_shadow_conformance",
    "main",
]

GENESIS_HASH: str = "0" * 64

from stigmerig.engine_shadow import compare_command_outputs, normalize_volatile_fields

_SHA256_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")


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


def _check_audit_hash_golden_vectors(cwd: Path) -> str | None:
    """Case 7: verify fixed golden vector formula and real temp-rig audit.db rows."""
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
    return _verify_audit_db_rows(cwd / ".stigmerig" / "audit.db")


def run_conformance(bin_cmd: Sequence[str] | None = None) -> dict[str, Any]:
    """Run all 7 black-box conformance cases against a fresh temp StigmeRig directory."""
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
        cases = (
            ("help", lambda: _check_help(cmd, cwd, env)),
            ("guide_json", lambda: _check_guide_json(cmd, cwd, env)),
            ("task_lifecycle_sod", lambda: _check_task_lifecycle_sod(cmd, cwd, env)),
            ("gate_changed_json", lambda: _check_gate_changed_json(cmd, cwd, env)),
            ("traps_scan_root", lambda: _check_traps_scan_root(cmd, cwd, env)),
            ("audit_verify_json", lambda: _check_audit_verify_json(cmd, cwd, env)),
            ("audit_hash_golden_vectors", lambda: _check_audit_hash_golden_vectors(cwd)),
        )
        for name, fn in cases:
            err = fn()
            if err is None:
                passed += 1
            else:
                failures.append({"case": name, "reason": err})
    return {"ok": len(failures) == 0, "cases_passed": passed, "failures": failures}


def _compare_help_pair(py_cmd: Sequence[str], target_cmd: Sequence[str], cwd: Path, env: Mapping[str, str]) -> str | None:
    py_proc = _run_cli(py_cmd, ["--help"], cwd, env)
    tg_proc = _run_cli(target_cmd, ["--help"], cwd, env)
    if py_proc.returncode != 0 or tg_proc.returncode != 0:
        return f"--help rc mismatch py={py_proc.returncode} target={tg_proc.returncode}"
    for label, text in (("python", py_proc.stdout or ""), ("target", tg_proc.stdout or "")):
        low = text.lower()
        if "task" not in low or "audit" not in low:
            return f"{label} --help missing 'task' or 'audit'"
    return None


def _compare_audit_verify_step(
    py_proc: subprocess.CompletedProcess[str],
    tg_proc: subprocess.CompletedProcess[str],
) -> str | None:
    py_data, py_err = _parse_json_stdout(py_proc)
    tg_data, tg_err = _parse_json_stdout(tg_proc)
    if py_err or tg_err or not isinstance(py_data, dict) or not isinstance(tg_data, dict):
        return py_err or tg_err or "audit verify JSON must be object"
    if py_data.get("ok") != tg_data.get("ok") or py_data.get("entries") != tg_data.get("entries"):
        return f"audit verify mismatch py={py_data} target={tg_data}"
    if py_data.get("message") != tg_data.get("message"):
        return f"audit verify message mismatch py={py_data.get('message')!r} target={tg_data.get('message')!r}"
    return None


def _compare_guide_step(
    py_proc: subprocess.CompletedProcess[str],
    tg_proc: subprocess.CompletedProcess[str],
) -> str | None:
    py_data, py_err = _parse_json_stdout(py_proc)
    tg_data, tg_err = _parse_json_stdout(tg_proc)
    if py_err or tg_err or not isinstance(py_data, dict) or not isinstance(tg_data, dict):
        return py_err or tg_err or "guide JSON must be object"
    if py_data.get("ok") != tg_data.get("ok") or py_data.get("tier") != tg_data.get("tier"):
        return f"guide ok/tier mismatch py={py_data.get('tier')!r} target={tg_data.get('tier')!r}"
    policy = tg_data.get("policy")
    if not isinstance(policy, dict) or not isinstance(policy.get("high_friction_globs"), list):
        return "target guide missing policy.high_friction_globs list"
    if policy.get("capabilities") != py_data.get("policy", {}).get("capabilities"):
        return "guide policy.capabilities mismatch"
    return None


def _compare_slice_step(
    label: str,
    args: Sequence[str],
    pair: tuple[Sequence[str], Sequence[str]],
    rigs: tuple[Path, Path],
    env: Mapping[str, str],
) -> str | None:
    py_cmd, tg_cmd = pair
    py_rig, tg_rig = rigs
    py_proc = _run_cli(py_cmd, ["--rig-dir", str(py_rig), *args], py_rig.parent, env)
    tg_proc = _run_cli(tg_cmd, ["--rig-dir", str(tg_rig), *args], tg_rig.parent, env)
    if py_proc.returncode != tg_proc.returncode:
        return f"{label} rc mismatch py={py_proc.returncode} target={tg_proc.returncode}"
    if label == "audit_verify_json":
        return _compare_audit_verify_step(py_proc, tg_proc)
    if label == "guide_json":
        return _compare_guide_step(py_proc, tg_proc)
    diff = compare_command_outputs(py_proc, tg_proc, py_rig_path=str(py_rig), rust_rig_path=str(tg_rig))
    return None if diff["match"] else f"{label} output mismatch: {diff['diffs'][:3]}"


def run_shadow_conformance(bin_cmd: Sequence[str] | str | None = None) -> dict[str, Any]:
    """Run v0.19.0 native slice parity checks against isolated Python-seeded snapshot clones."""
    from stigmerig.engine_shadow import clone_rig_snapshot

    py_cmd = [sys.executable, "-m", "stigmerig"]
    tg_cmd = _resolve_bin_cmd(bin_cmd)
    env = _build_clean_env()
    env.pop("STIGMERIG_ENGINE", None)
    failures: list[dict[str, str]] = []
    passed = 0
    with tempfile.TemporaryDirectory(prefix="stigmerig-shadow-conf-") as tmp:
        root = Path(tmp)
        seed_dir = root / "seed"
        seed_dir.mkdir()
        init_err = _run_ok_steps(
            py_cmd,
            seed_dir,
            env,
            [
                ("seed_init", ["init"]),
                ("seed_task", ["task", "create", "--id", "TSK-SHD-001", "--title", "Shadow parity task"]),
            ],
        )
        if init_err is not None:
            return {"ok": False, "cases_passed": 0, "failures": [{"case": "seed", "reason": init_err}]}
        py_rig = clone_rig_snapshot(seed_dir / ".stigmerig", root / "py" / ".stigmerig")
        tg_rig = clone_rig_snapshot(seed_dir / ".stigmerig", root / "tg" / ".stigmerig")
        cases: list[tuple[str, Sequence[str] | None]] = [
            ("help", None),
            ("guide_json", ["guide", "--json"]),
            ("refocus_no_git", ["refocus", "--no-git"]),
            ("task_list_json", ["task", "list", "--json"]),
            ("task_get", ["task", "get", "--id", "TSK-SHD-001"]),
            ("task_claim_json", ["task", "claim", "--id", "TSK-SHD-001", "--agent", "builder/agent-a", "--json"]),
            ("task_review", ["task", "review", "--id", "TSK-SHD-001", "--agent", "builder/agent-a", "--summary", "Ready"]),
            ("audit_verify_json", ["audit", "verify", "--json"]),
        ]
        for name, argv in cases:
            err = (
                _compare_help_pair(py_cmd, tg_cmd, py_rig.parent, env)
                if argv is None
                else _compare_slice_step(name, argv, (py_cmd, tg_cmd), (py_rig, tg_rig), env)
            )
            if err is None:
                passed += 1
            else:
                failures.append({"case": name, "reason": err})
    return {"ok": len(failures) == 0, "cases_passed": passed, "failures": failures}


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint emitting conformance JSON and exit code 0 iff ok."""
    parser = argparse.ArgumentParser(description="StigmeRig black-box CLI conformance runner")
    parser.add_argument("--bin", dest="bin_cmd", default=None, help="Target stigmerig binary or command")
    parser.add_argument("--shadow", action="store_true", help="Run isolated v0.19.0 native slice shadow parity")
    args = parser.parse_args(argv)
    result = run_shadow_conformance(bin_cmd=args.bin_cmd) if args.shadow else run_conformance(bin_cmd=args.bin_cmd)
    sys.stdout.write(json.dumps(result, indent=2) + "\n")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
