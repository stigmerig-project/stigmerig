"""Windows concurrent Python and Rust WAL writer stress test (Opus Gate 2 Condition 6)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time

import pytest

from stigmerig.db import StigmeRigDB

_DEFAULT_SPIKE_BIN: Path | None = None


def _find_rust_binary() -> Path | None:
    env_bin = os.environ.get("STIGMERIG_BIN", "").strip()
    if env_bin and Path(env_bin).is_file():
        return Path(env_bin)
    if _DEFAULT_SPIKE_BIN is not None and _DEFAULT_SPIKE_BIN.is_file():
        return _DEFAULT_SPIKE_BIN
    repo_bin = Path(__file__).resolve().parents[1] / "target" / "release" / (
        "stigmerig-cli.exe" if os.name == "nt" else "stigmerig-cli"
    )
    if repo_bin.is_file():
        return repo_bin
    on_path = shutil.which("stigmerig-cli")
    return Path(on_path) if on_path else None


def _run_with_retry(fn: object, attempts: int = 8) -> None:
    last_exc: Exception | None = None
    for idx in range(attempts):
        try:
            fn()  # type: ignore[operator]
            return
        except (sqlite3.OperationalError, RuntimeError) as exc:
            last_exc = exc
            time.sleep(0.05 * (idx + 1))
    if last_exc is not None:
        raise last_exc


def _py_claim_and_review(rig_dir: Path, task_id: str) -> None:
    rig = StigmeRigDB(rig_dir=rig_dir)
    agent = f"py-builder/{task_id}"

    def _claim() -> None:
        if not rig.claim_task(task_id, agent, ignore_backpressure=True):
            raise RuntimeError(f"python claim failed for {task_id}")

    def _review() -> None:
        ok, msg = rig.submit_for_review(task_id, agent, "Python WAL stress ready")
        if not ok:
            raise RuntimeError(f"python review failed for {task_id}: {msg}")

    _run_with_retry(_claim)
    _run_with_retry(_review)


def _rust_claim_and_review(bin_path: Path, rig_dir: Path, task_id: str) -> None:
    agent = f"rs-builder/{task_id}"
    steps = [
        ["--rig-dir", str(rig_dir), "task", "claim", "--id", task_id, "--agent", agent, "--force-backpressure", "--json"],
        ["--rig-dir", str(rig_dir), "task", "review", "--id", task_id, "--agent", agent, "--summary", "Rust WAL stress ready"],
    ]
    for args in steps:
        def _exec(cmd_args: list[str] = args) -> None:
            proc = subprocess.run([str(bin_path), *cmd_args], capture_output=True, text=True, timeout=30, check=False)
            if proc.returncode != 0:
                raise RuntimeError(f"rust {cmd_args} failed rc={proc.returncode}: {proc.stderr.strip()}")
        _run_with_retry(_exec)


@pytest.mark.serial
@pytest.mark.sqlite
def test_concurrent_python_and_rust_wal_writers(tmp_path: Path) -> None:
    bin_path = _find_rust_binary()
    if bin_path is None:
        pytest.skip("stigmerig-cli release binary not built")
    rig_dir = tmp_path / ".stigmerig"
    rig = StigmeRigDB(rig_dir=rig_dir)
    rig.init_rig(scaffold_icm=False)
    task_ids = [f"TSK-CONC-{i:02d}" for i in range(16)]
    for tid in task_ids:
        rig.create_task(tid, f"WAL stress {tid}")

    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [
            pool.submit(_py_claim_and_review, rig_dir, tid)
            if i % 2 == 0
            else pool.submit(_rust_claim_and_review, bin_path, rig_dir, tid)
            for i, tid in enumerate(task_ids)
        ]
        for fut in futs:
            fut.result()

    for tid in task_ids:
        task = rig.get_task(tid)
        assert task is not None
        assert task["status"] == "review"
        assert task["version"] == 2

    py_proc = subprocess.run(
        [sys.executable, "-m", "stigmerig", "--rig-dir", str(rig_dir), "audit", "verify", "--json"],
        capture_output=True, text=True, check=True,
    )
    rs_proc = subprocess.run(
        [str(bin_path), "--rig-dir", str(rig_dir), "audit", "verify", "--json"],
        capture_output=True, text=True, check=True,
    )
    py_res = json.loads(py_proc.stdout)
    rs_res = json.loads(rs_proc.stdout)
    assert py_res["ok"] is True and rs_res["ok"] is True
    assert py_res["entries"] == rs_res["entries"] == 48
    assert py_res["merkle_root"] == rs_res["merkle_root"]
