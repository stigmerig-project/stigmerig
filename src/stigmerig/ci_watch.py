"""Pure-stdlib GitHub Actions CI watcher with regex-allowlisted failure digest."""

from __future__ import annotations

import json
from pathlib import Path
import random
import re
import subprocess
import time
from typing import Any, Callable, Dict, List, Optional, Sequence

_ANSI_RE = re.compile(r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_].*?\x1b\\|\[[0-9;?]*[ -/]*[@-~])", re.DOTALL)
_CTRL_BIDI_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\U000e0000-\U000e007f]")
_PYTEST_NODE_RE = re.compile(r"^[A-Za-z0-9_./-]+\.py::[A-Za-z0-9_\[\].:-]+$", re.ASCII)
_REPO_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_][A-Za-z0-9_.-]*$", re.ASCII)
_WORKFLOW_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*\.ya?ml$", re.ASCII)
_DIGITS_RE = re.compile(r"^[0-9]+$", re.ASCII)
_MAX_NODE_IDS = 20
_DEFAULT_DIGEST_MAX = 2048
_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$", re.ASCII)
_GIT_ENV_STRIP: frozenset[str] = frozenset({
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_PREFIX",
    "GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_COUNT",
})


def _clean_subproc_env() -> dict[str, str]:
    import os

    return {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP}


def _default_runner(cmd: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    cwd = kwargs.get("cwd")
    return subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd is not None else None,
        env=_clean_subproc_env() if cmd and cmd[0] == "git" else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=kwargs.get("timeout", 30),
        check=False,
    )


def strip_control_chars(text: str) -> str:
    """Remove ANSI CSI/OSC/DCS escapes, C0/C1 controls, zero-width, and bidi chars."""
    cleaned = _ANSI_RE.sub("", text or "")
    return _CTRL_BIDI_RE.sub("", cleaned)


def _safe_run_id(run_id: int | str) -> str:
    s = str(run_id or "")
    return s if _DIGITS_RE.fullmatch(s) else "unknown"


def extract_pytest_digest(raw_log: str, run_id: int | str, max_bytes: int = _DEFAULT_DIGEST_MAX) -> str:
    """Return <=max_bytes regex-allowlisted pytest node IDs or non-pytest fallback."""
    cap = max(64, min(int(max_bytes), _DEFAULT_DIGEST_MAX))
    seen: list[str] = []
    for raw_line in strip_control_chars(raw_log).splitlines():
        line = raw_line.strip()
        if line.startswith("FAILED "):
            candidate = line[7:].split(" - ", 1)[0].split()[0]
        elif line.startswith("ERROR "):
            candidate = line[6:].split(" - ", 1)[0].split()[0]
        else:
            continue
        if _PYTEST_NODE_RE.fullmatch(candidate) and candidate not in seen:
            seen.append(candidate)
            if len(seen) >= _MAX_NODE_IDS:
                break
    safe_id = _safe_run_id(run_id)
    if not seen:
        return f"non-pytest failure; see run {safe_id}"[:cap]
    out_lines: list[str] = []
    total = 0
    for node_id in seen:
        enc = (node_id + ("\n" if out_lines else "")).encode("utf-8")
        if total + len(enc) > cap:
            break
        out_lines.append(node_id)
        total += len(enc)
    return "\n".join(out_lines) if out_lines else f"non-pytest failure; see run {safe_id}"[:cap]


def _fail_closed(reason: str, head_sha: str = "", run_id: str = "") -> Dict[str, Any]:
    return {"ok": False, "exit_code": 2, "status": "fail_closed", "reason": reason, "head_sha": head_sha, "run_id": run_id, "digest": ""}


def _resolve_repo(repo: str, cwd: Path, runner_fn: Callable[..., subprocess.CompletedProcess[str]]) -> str:
    if repo:
        return repo if _REPO_RE.fullmatch(repo) else ""
    proc = runner_fn(["gh", "repo", "view", "--json", "nameWithOwner"], cwd=cwd, timeout=15)
    if proc.returncode != 0:
        return ""
    try:
        cand = str(json.loads(proc.stdout or "{}").get("nameWithOwner") or "")
        return cand if _REPO_RE.fullmatch(cand) else ""
    except ValueError:
        return ""


def _resolve_target_sha(ref: str, cwd: Path, runner_fn: Callable[..., subprocess.CompletedProcess[str]]) -> str:
    if ref and (ref.startswith("-") or "\x00" in ref or ".." in ref):
        return ""
    if ref and _SHA_RE.fullmatch(ref) and len(ref) == 40:
        return ref.lower()
    cmd = ["git", "rev-parse", "--verify", ref or "HEAD"]
    proc = runner_fn(cmd, cwd=cwd, timeout=10)
    out = proc.stdout.strip().lower() if proc.returncode == 0 else ""
    return out if _SHA_RE.fullmatch(out) and len(out) == 40 else ""


def _verify_post_poll_state(watched_sha: str, cwd: Path, runner_fn: Callable[..., subprocess.CompletedProcess[str]]) -> Optional[str]:
    head_proc = runner_fn(["git", "rev-parse", "HEAD"], cwd=cwd, timeout=10)
    if head_proc.returncode != 0 or head_proc.stdout.strip().lower() != watched_sha.lower():
        return "local HEAD drift detected after CI poll"
    status_proc = runner_fn(["git", "status", "--porcelain"], cwd=cwd, timeout=10)
    if status_proc.returncode != 0 or status_proc.stdout.strip():
        return "working tree became dirty after CI poll"
    return None


def _list_matching_runs(
    sha: str,
    workflow: str,
    repo: str,
    cwd: Path,
    runner_fn: Callable[..., subprocess.CompletedProcess[str]],
) -> tuple[Optional[list[dict[str, Any]]], Optional[str]]:
    if not _WORKFLOW_RE.fullmatch(workflow or ""):
        return None, f"invalid workflow name: {workflow!r}"
    if repo and not _REPO_RE.fullmatch(repo):
        return None, f"invalid repo name: {repo!r}"
    cmd = [
        "gh", "run", "list",
        "--commit", sha,
        "--workflow", workflow,
        "--json", "databaseId,headSha,status,conclusion,workflowName,event",
        "--limit", "20",
    ]
    if repo:
        cmd.extend(["--repo", repo])
    try:
        proc = runner_fn(cmd, cwd=cwd, timeout=20)
    except FileNotFoundError:
        return None, "gh CLI not found"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"gh run list error: {type(exc).__name__}"
    if proc.returncode != 0:
        return None, "gh run list failed"
    try:
        data = json.loads(proc.stdout or "[]")
    except ValueError:
        return None, "gh run list returned invalid JSON"
    if not isinstance(data, list):
        return None, "gh run list returned non-list JSON"
    return [r for r in data if isinstance(r, dict) and str(r.get("headSha", "")).lower() == sha.lower()], None


def _fetch_failure_digest(
    run_id: int | str,
    repo: str,
    max_bytes: int,
    cwd: Path,
    runner_fn: Callable[..., subprocess.CompletedProcess[str]],
) -> str:
    safe_id = _safe_run_id(run_id)
    if safe_id == "unknown":
        return "non-pytest failure; see run unknown"
    cmd = ["gh", "run", "view", safe_id, "--log-failed"]
    if repo and _REPO_RE.fullmatch(repo):
        cmd.extend(["--repo", repo])
    try:
        proc = runner_fn(cmd, cwd=cwd, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return f"non-pytest failure; see run {safe_id}"
    return extract_pytest_digest(proc.stdout or "", run_id=safe_id, max_bytes=max_bytes)


def _evaluate_workflow_runs(
    matched: list[dict[str, Any]],
    repo: str,
    digest_max_bytes: int,
    cwd: Path,
    runner_fn: Callable[..., subprocess.CompletedProcess[str]],
) -> tuple[str, Optional[Dict[str, Any]]]:
    if not matched:
        return "missing", None
    latest = matched[0]
    run_id = str(latest.get("databaseId", ""))
    status = str(latest.get("status", "")).lower()
    conclusion = str(latest.get("conclusion", "")).lower()
    if status != "completed":
        return "pending", {"run_id": run_id}
    if conclusion == "success":
        return "green", {"run_id": run_id}
    digest = _fetch_failure_digest(run_id, repo, digest_max_bytes, cwd, runner_fn)
    return "red", {"ok": False, "exit_code": 1, "status": "red", "reason": f"workflow conclusion={conclusion or 'failure'}", "run_id": run_id, "digest": digest}


def _jittered_sleep(interval_s: float) -> float:
    return max(0.0, float(interval_s) * random.uniform(0.8, 1.2))


def _poll_once(
    target_sha: str,
    wfs: list[str],
    eff_repo: str,
    digest_max_bytes: int,
    work_dir: Path,
    run_cmd: Callable[..., subprocess.CompletedProcess[str]],
) -> tuple[str, Dict[str, Any]]:
    last_run_id = ""
    for wf in wfs:
        matched, err = _list_matching_runs(target_sha, wf, eff_repo, work_dir, run_cmd)
        if err is not None or matched is None:
            return "fail", _fail_closed(err or "gh run list error", head_sha=target_sha)
        state, detail = _evaluate_workflow_runs(matched, eff_repo, digest_max_bytes, work_dir, run_cmd)
        if state == "missing":
            return "fail", _fail_closed(f"zero matching runs for {wf} at {target_sha[:12]}", head_sha=target_sha)
        if state == "red" and detail is not None:
            return "red", {**detail, "head_sha": target_sha}
        if state == "pending":
            return "pending", {"run_id": str((detail or {}).get("run_id", ""))}
        last_run_id = str((detail or {}).get("run_id", last_run_id))
    return "green", {"run_id": last_run_id}


def watch_github_ci(
    *,
    ref: str = "",
    repo: str = "",
    workflows: Optional[Sequence[str]] = None,
    timeout_s: float = 1200.0,
    **opts: Any,
) -> Dict[str, Any]:
    """Poll required GitHub Actions workflows for a commit SHA with fail-closed TOCTOU checks."""
    work_dir = Path(opts["cwd"]) if opts.get("cwd") is not None else Path.cwd()
    run_cmd = opts.get("runner_fn") or _default_runner
    do_sleep = opts.get("sleep_fn") or time.sleep
    poll_interval_s = float(opts.get("poll_interval_s", 30.0))
    digest_max_bytes = int(opts.get("digest_max_bytes", _DEFAULT_DIGEST_MAX))
    wfs = list(workflows or ("test.yml",))
    target_sha = _resolve_target_sha(ref, work_dir, run_cmd)
    if not target_sha:
        return _fail_closed("unable to resolve target commit SHA")
    eff_repo = _resolve_repo(repo, work_dir, run_cmd)
    deadline = time.monotonic() + max(0.0, float(timeout_s))
    while True:
        state, info = _poll_once(target_sha, wfs, eff_repo, digest_max_bytes, work_dir, run_cmd)
        if state in ("fail", "red"):
            return info
        if state == "green":
            last_run_id = str(info.get("run_id", ""))
            drift = _verify_post_poll_state(target_sha, work_dir, run_cmd)
            if drift is not None:
                return _fail_closed(drift, head_sha=target_sha, run_id=last_run_id)
            return {"ok": True, "exit_code": 0, "status": "green", "reason": "all required workflows succeeded", "head_sha": target_sha, "run_id": last_run_id, "digest": ""}
        if time.monotonic() >= deadline:
            return _fail_closed("timeout waiting for GitHub CI run", head_sha=target_sha)
        do_sleep(_jittered_sleep(poll_interval_s))
