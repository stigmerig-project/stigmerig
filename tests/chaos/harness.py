"""Reusable helpers for isolated behavioral persona chaos tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class CliResult:
    """Captured subprocess result from a StigmeRig CLI invocation."""

    returncode: int
    stdout: str
    stderr: str
    json_payload: Any | None


def _try_parse_json(raw: str) -> Any | None:
    stripped = raw.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        return None


def _build_env(env_overrides: dict[str, str] | None) -> dict[str, str]:
    env = os.environ.copy()
    env.setdefault("PYTHONIOENCODING", "utf-8")
    if env_overrides:
        env.update(env_overrides)
    return env


def run_rig_cli(
    rig_dir: Path,
    args: list[str],
    env_overrides: dict[str, str] | None = None,
    cwd: Path | None = None,
) -> CliResult:
    """Invoke the StigmeRig CLI against an isolated rig directory."""
    cmd = [sys.executable, "-m", "stigmerig", "--rig-dir", str(rig_dir), *args]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        env=_build_env(env_overrides),
        cwd=str(cwd) if cwd else None,
        check=False,
    )
    return CliResult(
        returncode=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        json_payload=_try_parse_json(proc.stdout),
    )


def init_solo_rig(tmp_path: Path) -> Path:
    """Initialize an isolated solo-profile rig inside tmp_path/repo."""
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    rig_dir = repo / ".stigmerig"
    res = run_rig_cli(rig_dir, ["init", "--profile", "solo", "--no-icm"], cwd=repo)
    assert res.returncode == 0, f"init failed: {res.stdout}\n{res.stderr}"
    return rig_dir


def run_git(repo: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    """Run a git command inside an isolated temporary repository."""
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        check=False,
    )


def init_git_rig(tmp_path: Path, profile: str = "team") -> tuple[Path, Path]:
    """Create an initialized git repository and StigmeRig directory."""
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    assert run_git(repo, ["init", "-b", "main"]).returncode == 0
    assert run_git(repo, ["config", "user.name", "Chaos Tester"]).returncode == 0
    assert run_git(repo, ["config", "user.email", "chaos@example.invalid"]).returncode == 0
    (repo / "README.md").write_text("# Chaos Repo\n", encoding="utf-8")
    assert run_git(repo, ["add", "README.md"]).returncode == 0
    assert run_git(repo, ["commit", "-m", "chore: initial commit"]).returncode == 0
    rig_dir = repo / ".stigmerig"
    res = run_rig_cli(rig_dir, ["init", "--profile", profile, "--no-icm"], cwd=repo)
    assert res.returncode == 0, f"init failed: {res.stdout}\n{res.stderr}"
    return repo, rig_dir


def assert_no_traceback(res: CliResult) -> None:
    """Verify CLI output contains no raw Python traceback."""
    marker = "Traceback (most recent call last):"
    assert marker not in res.stdout, f"Traceback in stdout:\n{res.stdout}"
    assert marker not in res.stderr, f"Traceback in stderr:\n{res.stderr}"


def send_mcp_rpc(
    rig_dir: Path,
    requests: list[dict[str, Any]],
    env_overrides: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Send newline-delimited JSON-RPC 2.0 requests to stdio MCP server."""
    cmd = [
        sys.executable,
        "-m",
        "stigmerig",
        "--rig-dir",
        str(rig_dir),
        "mcp",
        "--root",
        str(rig_dir.parent),
    ]
    payload = "".join(json.dumps(req) + "\n" for req in requests)
    proc = subprocess.run(
        cmd,
        cwd=str(rig_dir.parent),
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        env=_build_env(env_overrides),
        check=False,
    )
    responses: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        parsed = _try_parse_json(line)
        if isinstance(parsed, dict):
            responses.append(parsed)
    return responses
