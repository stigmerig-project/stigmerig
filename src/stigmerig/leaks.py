"""Zero-dependency secret and credential leak scanner for StigmeRig."""

from __future__ import annotations

from collections import Counter
import argparse
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Optional, Sequence

from stigmerig.traps import DEFAULT_PRUNED_DIRS


SCANNABLE_EXTENSIONS: frozenset[str] = frozenset({
    ".py",
    ".pyi",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".md",
    ".json",
    ".txt",
    ".ps1",
    ".sh",
    ".bash",
    ".yml",
    ".yaml",
    ".toml",
    ".cfg",
    ".ini",
    ".sql",
    ".rs",
    ".go",
})

# Hex escapes prevent self-referential pattern matches when scanning leaks.py.
DEFAULT_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"__Secure-1PSID\x3d[\w-]{30,}"), "YouTube __Secure-1PSID Cookie"),
    (re.compile(r"SAPISID\x3d[\w-]{20,}"), "YouTube SAPISID Cookie"),
    (re.compile(r"\x23 Netscape HTTP Cookie File"), "Netscape Cookie File Header"),
    (re.compile(r"Authorization:\s*Bearer\s+[A-Za-z0-9_\-\.]{30,}"), "Bearer Token"),
    (re.compile(r"sk-[a-zA-Z0-9]{20,}"), "OpenAI/Anthropic API Key"),
    (re.compile(r"AIza[0-9A-Za-z-_]{35}"), "Google API Key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}"), "GitHub Personal/App Token"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS Access Key ID"),
    (
        re.compile(r"(?:SESSION_SECRET|JWT_SECRET|APP_SECRET)\s*\x3d\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
        "Hardcoded Session/JWT Secret",
    ),
    (re.compile(r"\x2d{5}BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY\x2d{5}"), "PEM Private Key Header"),
    (re.compile(r"ASIA[0-9A-Z]{16}"), "AWS Session Access Key ID"),
    (re.compile(r"sk\x2dant\x2d[A-Za-z0-9_\-]{20,}"), "Anthropic API Key"),
    (re.compile(r"sk\x2dproj\x2d[A-Za-z0-9_\-]{20,}"), "OpenAI Project API Key"),
    (re.compile(r"xox[baprs]\x2d[A-Za-z0-9\-]{10,}"), "Slack Token"),
    (re.compile(r"hf\x5f[A-Za-z0-9]{20,}"), "HuggingFace Access Token"),
    (re.compile(r"glpat\x2d[A-Za-z0-9_\-]{20,}"), "GitLab Personal Access Token"),
    (re.compile(r"npm\x5f[A-Za-z0-9]{36}"), "npm Access Token"),
    (re.compile(r"gsk\x5f[A-Za-z0-9]{20,}"), "Groq API Key"),
)

_MAX_FILE_BYTES: int = 2 * 1024 * 1024

_ENTROPY_ASSIGN_RE: re.Pattern[str] = re.compile(
    r"""(?i)\b(?:api[_-]?key|token|secret|password|passwd|private[_-]?key|auth[_-]?token|auth)\b\s*[:=]\s*['"]([^'"]{24,})['"]"""
)
_HEX64_RE: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]{64}$")
_PLACEHOLDER_PREFIXES: tuple[str, ...] = ("test_", "example", "dummy", "changeme", "xxxx")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character for a candidate secret value."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = float(len(text))
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _is_skipped_entropy_candidate(val: str) -> bool:
    low = val.strip().lower()
    return bool(_HEX64_RE.fullmatch(low)) or low.startswith(_PLACEHOLDER_PREFIXES)


def find_entropy_findings(rel_path: str, text: str, threshold: float = 4.5) -> list[dict[str, Any]]:
    """Return high-entropy secret-like assignment findings (skipping comments, SHA-256, placeholders)."""
    findings: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith(("#", "//", "/*", "*")):
            continue
        for match in _ENTROPY_ASSIGN_RE.finditer(line):
            candidate = match.group(1)
            if _is_skipped_entropy_candidate(candidate):
                continue
            ent = round(shannon_entropy(candidate), 3)
            if ent >= threshold:
                findings.append({
                    "path": rel_path,
                    "line": lineno,
                    "description": f"High-entropy credential candidate (H={ent})",
                    "entropy": ent,
                    "source": "entropy",
                })
    return findings


def _rel_posix(filepath: Path, root: Path) -> str:
    """Return a clean POSIX path relative to root when possible."""
    try:
        return filepath.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return filepath.as_posix()


_AIRGAP_DIRS_CF: frozenset[str] = frozenset({"restricted", "personal"})
_AIRGAP_SENTINEL_CF: str = "do_not_read_unless_requested.md"


def _is_airgap_part(name: str) -> bool:
    low = name.casefold()
    return low in _AIRGAP_DIRS_CF or low == _AIRGAP_SENTINEL_CF


def _dir_has_sentinel(dirpath: Path, sentinel_files: set[str]) -> bool:
    """Return True if any sentinel marker file (including default airgap marker) exists directly inside dirpath."""
    try:
        for entry in os.scandir(dirpath):
            low = entry.name.casefold()
            if low == _AIRGAP_SENTINEL_CF or low in sentinel_files:
                return True
    except OSError:
        return True
    return False


def _is_link_or_junction(path: Path) -> bool:
    """Return True if path is a POSIX/Windows symlink or NTFS reparse junction."""
    try:
        return path.is_symlink() or (hasattr(path, "is_junction") and bool(path.is_junction()))
    except OSError:
        return True


def _has_ancestor_sentinel(target: Path, root: Path, sentinel_files: set[str]) -> bool:
    """Check whether `target` or any ancestor directory holds a sentinel file."""
    cur = target if target.is_dir() else target.parent
    root_res = root.resolve()
    while True:
        if _dir_has_sentinel(cur, sentinel_files):
            return True
        try:
            if cur == root or cur.resolve() == root_res:
                return False
        except OSError:
            return False
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent


def _is_scannable_file(filepath: Path, ignore_files: set[str]) -> bool:
    """Check extension, ignore list, symlink/junction guard, and size limit for scanning."""
    if filepath.name in ignore_files or _is_link_or_junction(filepath) or not filepath.is_file():
        return False
    if filepath.suffix.lower() not in SCANNABLE_EXTENSIONS:
        return False
    try:
        return filepath.stat().st_size <= _MAX_FILE_BYTES
    except OSError:
        return False


def _collect_staged_paths(root: Path) -> list[Path]:
    """Return existing staged workspace file paths within `root`, skipping symlink/junction escapes."""
    res = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
        cwd=str(root),
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        stderr_txt = res.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git diff --cached failed in {root}: {stderr_txt}")
    root_res = root.resolve()
    items: list[Path] = []
    for raw in res.stdout.decode("utf-8", errors="replace").split("\x00"):
        if not raw:
            continue
        raw_path = root / raw
        if _is_link_or_junction(raw_path):
            continue
        try:
            resolved = raw_path.resolve()
        except OSError:
            continue
        if not resolved.is_relative_to(root_res) or not resolved.is_file():
            continue
        items.append(resolved)
    return items


def _walk_scannable_files(
    root: Path,
    pruned_dirs: set[str],
    sentinel_files: set[str],
    ignore_files: set[str],
    max_files: Optional[int] = None,
) -> tuple[list[Path], list[dict[str, str]], bool]:
    """Walk root tree recursively while pruning ignored, link/junction, or sentinel directories."""
    if _is_link_or_junction(root) or _dir_has_sentinel(root, sentinel_files):
        return [], [], False
    files: list[Path] = []
    warnings: list[dict[str, str]] = []
    for cur_dir, dirs, filenames in os.walk(root):
        cur_path = Path(cur_dir)
        kept_dirs: list[str] = []
        for d in sorted(dirs):
            d_path = cur_path / d
            if d in pruned_dirs or _is_airgap_part(d) or _is_link_or_junction(d_path) or _dir_has_sentinel(d_path, sentinel_files):
                continue
            kept_dirs.append(d)
        dirs[:] = kept_dirs
        for fname in sorted(filenames):
            if _is_airgap_part(fname):
                continue
            fpath = cur_path / fname
            if fname == ".env":
                warnings.append({
                    "type": "env_file",
                    "path": _rel_posix(fpath, root),
                    "message": "Plaintext .env file present; ensure it remains gitignored.",
                })
                continue
            if _is_scannable_file(fpath, ignore_files):
                files.append(fpath)
                if max_files is not None and len(files) > max_files:
                    return files, warnings, True
    return files, warnings, False


def _resolve_abs_explicit_path(raw: Path, root_res: Path) -> Path | None:
    try:
        resolved = raw.resolve()
    except OSError:
        return None
    if not resolved.is_relative_to(root_res) or _is_link_or_junction(raw):
        return None
    if any(_is_airgap_part(seg) for seg in resolved.relative_to(root_res).parts):
        return None
    return resolved


def _parse_safe_rel_parts(text: str) -> list[str] | None:
    if text.startswith(("/", "\\")) or (len(text) >= 2 and text[0].isalpha() and text[1] == ":"):
        return None
    parts = [seg for seg in text.replace("\\", "/").split("/") if seg and seg != "."]
    if not parts or ".." in parts or any(_is_airgap_part(seg) for seg in parts):
        return None
    return parts


def _is_safe_explicit_rel(raw: str | Path, root_res: Path) -> Path | None:
    text = str(raw)
    if not text or "\x00" in text:
        return None
    if isinstance(raw, Path) and raw.is_absolute():
        return _resolve_abs_explicit_path(raw, root_res)
    parts = _parse_safe_rel_parts(text)
    if parts is None:
        return None
    target = root_res.joinpath(*parts)
    try:
        if _is_link_or_junction(target) or not target.resolve().is_relative_to(root_res):
            return None
    except OSError:
        return None
    return target


def _filter_explicit_paths(
    root: Path,
    raw_paths: Sequence[str | Path],
    pruned_dirs: set[str],
    sentinel_files: set[str],
    ignore_files: set[str],
) -> tuple[list[Path], list[dict[str, str]]]:
    """Expand explicit file or directory paths into scannable files respecting airgap containment."""
    files: list[Path] = []
    warnings: list[dict[str, str]] = []
    seen: set[Path] = set()
    root_res = root.resolve()
    for raw in raw_paths:
        target = _is_safe_explicit_rel(raw, root_res)
        if target is None:
            warnings.append({"type": "unsafe_path", "path": "[REDACTED_SENTINEL_PATH]", "message": "Rejected unsafe or sentinel path."})
            continue
        if not target.exists() or _has_ancestor_sentinel(target, root_res, sentinel_files):
            if target.exists():
                warnings.append({"type": "sentinel_path", "path": "[REDACTED_SENTINEL_PATH]", "message": "Rejected sentinel ancestor path."})
            continue
        if target.is_dir():
            sub_files, sub_warns, _ = _walk_scannable_files(target, pruned_dirs, sentinel_files, ignore_files)
            for item in sub_files:
                if item not in seen:
                    seen.add(item)
                    files.append(item)
            warnings.extend(sub_warns)
        elif target not in seen and not _path_in_pruned_parts(target, root_res, pruned_dirs):
            seen.add(target)
            if target.name == ".env":
                warnings.append({
                    "type": "env_file",
                    "path": _rel_posix(target, root_res),
                    "message": "Plaintext .env file present; ensure it remains gitignored.",
                })
            elif _is_scannable_file(target, ignore_files):
                files.append(target)
    return files, warnings


def _path_in_pruned_parts(filepath: Path, root: Path, pruned_dirs: set[str]) -> bool:
    """Return True if any relative path component sits inside pruned_dirs."""
    try:
        parts = filepath.resolve().relative_to(root.resolve()).parts[:-1]
    except ValueError:
        parts = filepath.parts[:-1]
    return bool(set(parts) & pruned_dirs)


def _decode_file_bytes(raw: bytes) -> str:
    """Decode UTF-16LE BOM or UTF-8 bytes cleanly for secret and entropy scanning."""
    if raw.startswith(b"\xff\xfe"):
        return raw.decode("utf-16", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


def _scan_text_patterns(
    rel: str,
    content: str,
    patterns: Sequence[tuple[re.Pattern[str], str]],
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for line_no, line_text in enumerate(content.splitlines(), start=1):
        for pattern, description in patterns:
            if pattern.search(line_text):
                findings.append({"path": rel, "line": line_no, "description": description})
                break
    return findings


def scan_file_for_secrets(
    filepath: Path,
    patterns: Sequence[tuple[re.Pattern[str], str]] = DEFAULT_SECRET_PATTERNS,
    root: Optional[Path] = None,
) -> list[dict[str, Any]]:
    """Scan a single file line-by-line and return structured secret findings."""
    try:
        raw = filepath.read_bytes()
    except OSError:
        return []
    content = _decode_file_bytes(raw)
    rel = _rel_posix(filepath, root) if root is not None else filepath.as_posix()
    return _scan_text_patterns(rel, content, patterns)


def _scan_staged_env_blobs(
    root: Path,
    staged_paths: Sequence[Path],
    patterns: Sequence[tuple[re.Pattern[str], str]],
    use_entropy: bool,
) -> list[dict[str, Any]]:
    """Scan staged .env* file blobs via git show :path and emit findings."""
    findings: list[dict[str, Any]] = []
    for fpath in staged_paths:
        if fpath.name != ".env" and not fpath.name.startswith(".env."):
            continue
        rel = _rel_posix(fpath, root)
        findings.append({"path": rel, "line": 1, "description": "Staged .env file committed", "source": "staged_env"})
        proc = subprocess.run(
            ["git", "show", f":{rel}"],
            cwd=str(root),
            capture_output=True,
            shell=False,
            timeout=15,
        )
        if proc.returncode != 0 or len(proc.stdout) > _MAX_FILE_BYTES:
            continue
        content = _decode_file_bytes(proc.stdout)
        findings.extend(_scan_text_patterns(rel, content, patterns))
        if use_entropy:
            findings.extend(find_entropy_findings(rel, content))
    return findings


def _parse_git_diff_path(
    line: str,
    pruned_dirs: set[str],
    ignore_files: set[str],
) -> tuple[Optional[str], bool]:
    """Parse target relative path and skip flag from a git diff header line."""
    parts = line.split()
    if len(parts) < 4:
        return None, False
    b_path = parts[3][2:] if parts[3].startswith("b/") else parts[3]
    p = Path(b_path)
    skip = (p.name in ignore_files) or bool(set(p.parts) & pruned_dirs)
    return b_path, skip


def scan_git_history_for_secrets(
    repo_root: Path,
    commits_count: int,
    patterns: Sequence[tuple[re.Pattern[str], str]] = DEFAULT_SECRET_PATTERNS,
    pruned_dirs: Sequence[str] = (),
    ignore_files: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Scan added lines in the last N git commits for secret pattern matches."""
    if commits_count <= 0:
        return []
    res = subprocess.run(
        ["git", "log", "-p", f"-n{int(commits_count)}"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        check=False,
    )
    if res.returncode != 0:
        return []
    pruned_set = set(DEFAULT_PRUNED_DIRS) | set(pruned_dirs)
    ignore_set = set(ignore_files)
    findings: list[dict[str, Any]] = []
    cur_path: Optional[str] = None
    skip = False
    for line in res.stdout.splitlines():
        if line.startswith("diff --git "):
            cur_path, skip = _parse_git_diff_path(line, pruned_set, ignore_set)
            continue
        if skip or not cur_path or not line.startswith("+") or line.startswith("+++"):
            continue
        added = line[1:]
        for pattern, description in patterns:
            if pattern.search(added):
                findings.append({"path": cur_path, "description": description, "source": "git_history"})
                break
    return findings


def _validate_max_files_limit(raw_limit: Any) -> Optional[int]:
    """Validate optional --max-files limit; reject booleans and non-positive integers."""
    if raw_limit is None:
        return None
    if isinstance(raw_limit, bool) or not isinstance(raw_limit, int) or raw_limit <= 0:
        raise ValueError("--max-files must be a positive integer")
    return raw_limit


def _is_unsafe_root(raw_root: Path, sentinels: set[str]) -> bool:
    if _is_link_or_junction(raw_root):
        return True
    if any(_is_airgap_part(part) for part in raw_root.parts):
        return True
    if raw_root.is_dir():
        cur = raw_root.resolve()
        while True:
            if _dir_has_sentinel(cur, sentinels):
                return True
            if cur.parent == cur:
                break
            cur = cur.parent
    return False


def _unsafe_root_report() -> dict[str, Any]:
    return {
        "ok": False,
        "aborted_reason": "unsafe_root",
        "scanned_files": 0,
        "findings": [],
        "warnings": [{"type": "unsafe_root", "path": "[REDACTED_SENTINEL_PATH]", "message": "Refused symlink, junction, or sentinel root."}],
    }


def _merge_sentinel_files(raw: Any) -> set[str]:
    return {str(s).casefold() for s in raw if s} | {_AIRGAP_SENTINEL_CF}


def _scan_single_file_with_entropy(
    fpath: Path,
    root_path: Path,
    patterns: Sequence[tuple[re.Pattern[str], str]],
    use_entropy: bool,
) -> list[dict[str, Any]]:
    hits = scan_file_for_secrets(fpath, patterns=patterns, root=root_path)
    if not use_entropy:
        return hits
    try:
        if fpath.stat().st_size <= _MAX_FILE_BYTES:
            content = _decode_file_bytes(fpath.read_bytes())
            hits.extend(find_entropy_findings(_rel_posix(fpath, root_path), content))
    except OSError:
        return hits
    return hits


def run_secret_scan(root: str | Path, **options: Any) -> dict[str, Any]:
    """Execute configurable secret scan across paths, staged files, or git history."""
    raw_root = Path(root)
    sentinels = _merge_sentinel_files(options.get("sentinel_files", ()))
    if _is_unsafe_root(raw_root, sentinels):
        return _unsafe_root_report()
    root_path = raw_root.resolve()
    pruned = set(DEFAULT_PRUNED_DIRS) | set(options.get("extra_pruned_dirs", ()))
    ignores = set(options.get("ignore_files", ()))
    patterns = tuple(options.get("patterns") or (*DEFAULT_SECRET_PATTERNS, *options.get("extra_patterns", ())))
    paths = options.get("paths")
    staged_only = bool(options.get("staged_only", False))
    git_history = int(options.get("git_history", 0))
    allow_large_root = bool(options.get("allow_large_root", False))
    max_files = _validate_max_files_limit(options.get("max_files"))
    walk_cap = None if allow_large_root else max_files

    raw_targets: Sequence[str | Path] | None = paths
    if staged_only:
        staged = _collect_staged_paths(root_path)
        raw_targets = staged if paths is None else [p for p in staged if p in {Path(root_path / x).resolve() for x in paths}]
    if raw_targets is not None:
        files, warnings = _filter_explicit_paths(root_path, raw_targets, pruned, sentinels, ignores)
    else:
        files, warnings, exceeded = _walk_scannable_files(root_path, pruned, sentinels, ignores, max_files=walk_cap)
        if exceeded:
            return {
                "ok": False,
                "aborted_reason": "max_files_exceeded",
                "scanned_files": len(files),
                "max_files": max_files,
                "findings": [],
                "warnings": [],
            }

    findings: list[dict[str, Any]] = []
    use_entropy = bool(options.get("entropy", False))
    if staged_only:
        staged_targets = [Path(p) for p in (raw_targets or ())]
        findings.extend(_scan_staged_env_blobs(root_path, staged_targets, patterns, use_entropy))
    for fpath in files:
        findings.extend(_scan_single_file_with_entropy(fpath, root_path, patterns, use_entropy))
    if git_history > 0:
        findings.extend(
            scan_git_history_for_secrets(
                root_path,
                git_history,
                patterns=patterns,
                pruned_dirs=tuple(pruned),
                ignore_files=tuple(ignores),
            )
        )
    return {"ok": len(findings) == 0, "scanned_files": len(files), "findings": findings, "warnings": warnings}


def scan_secrets_in_paths(
    root: str | Path,
    paths: Optional[Sequence[str | Path]] = None,
    staged_only: bool = False,
    git_history: int = 0,
    extra_pruned_dirs: Sequence[str] = (),
    sentinel_files: Sequence[str] = (),
    **kwargs: Any,
) -> dict[str, Any]:
    """Scan workspace or repository paths for secret and credential leaks."""
    _ALLOWED = {"ignore_files", "extra_patterns", "entropy", "max_files", "allow_large_root"}
    unexpected = set(kwargs) - _ALLOWED
    if unexpected:
        raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unexpected))}")
    return run_secret_scan(
        root,
        paths=paths,
        staged_only=staged_only,
        git_history=git_history,
        extra_pruned_dirs=extra_pruned_dirs,
        sentinel_files=sentinel_files,
        ignore_files=kwargs.get("ignore_files", ()),
        extra_patterns=kwargs.get("extra_patterns", ()),
        entropy=bool(kwargs.get("entropy", False)),
        max_files=kwargs.get("max_files"),
        allow_large_root=bool(kwargs.get("allow_large_root", False)),
    )


def add_secrets_parser(subparsers: Any) -> argparse.ArgumentParser:
    """Register `stigmerig secrets scan` CLI parser."""
    p_sec = subparsers.add_parser("secrets", help="Scan files and staged diffs for credential leaks")
    sec_sub = p_sec.add_subparsers(dest="subcommand", required=True)
    p_scan = sec_sub.add_parser("scan", help="Scan directory, staged files, or explicit paths")
    p_scan.add_argument("--root", default=None, help="Repository or directory root (defaults to --rig-dir parent when explicit)")
    p_scan.add_argument("--staged", action="store_true", help="Scan only git staged files")
    p_scan.add_argument("--paths", nargs="+", default=None, help="Explicit file or directory paths")
    p_scan.add_argument("--git-history", type=int, default=0, help="Scan last N commits in git history")
    p_scan.add_argument("--entropy", action="store_true", default=False, help="Enable opt-in Shannon-entropy DLP scanning")
    p_scan.add_argument("--max-files", type=int, default=10000, dest="max_files", help="Abort directory walk if scannable files exceed limit")
    p_scan.add_argument("--allow-large-root", action="store_true", default=False, dest="allow_large_root", help="Bypass --max-files guard")
    p_scan.add_argument("--json", action="store_true", help="Emit structured JSON output")
    return p_sec


def _print_secrets_text(res: dict[str, Any]) -> None:
    """Emit concise human-readable secret scan summary."""
    for warn in res.get("warnings", []):
        print(f"[WARN] {warn['path']}: {warn['message']}")
    for item in res.get("findings", []):
        loc = f":{item['line']}" if "line" in item else ""
        print(f"[FAIL] {item['description']} found in {item['path']}{loc}")
    status = "PASS" if res["ok"] else "FAIL"
    reason = f" ({res['aborted_reason']})" if res.get("aborted_reason") else ""
    print(f"[{status}]{reason} Scanned {res['scanned_files']} file(s), {len(res['findings'])} finding(s).")


def _load_leaks_rig_defaults(args: argparse.Namespace, root_path: Path) -> dict[str, Any]:
    """Load scan exclusions, sentinels, ignores, and custom secret patterns from rig config."""
    from stigmerig.db import load_rig_config, resolve_rig_dir

    explicit_rig = getattr(args, "rig_dir", None) or os.environ.get("STIGMERIG_ROOT")
    if explicit_rig:
        rig_dir = resolve_rig_dir(explicit_rig)
    else:
        cand = root_path / ".stigmerig"
        rig_dir = cand if (cand / "rig.json").is_file() else resolve_rig_dir(None)
    cfg = load_rig_config(rig_dir)
    return {
        "exclude_dirs": cfg["scan"]["exclude_dirs"],
        "sentinel_files": cfg["scan"]["sentinel_files"],
        "ignore_files": cfg["scan"]["ignore_files"],
        "extra_patterns": cfg["secrets"]["extra_patterns"],
    }


def _resolve_secrets_root(args: argparse.Namespace) -> Path:
    """Resolve secrets scan root without following symlinks/junctions on explicit --root."""
    raw_root = getattr(args, "root", None)
    if raw_root is not None:
        return Path(raw_root)
    explicit_rig = getattr(args, "rig_dir", None)
    if explicit_rig:
        from stigmerig.db import resolve_rig_dir

        return resolve_rig_dir(explicit_rig).parent.resolve()
    return Path(".").resolve()


def run_secrets_command(args: argparse.Namespace) -> int:
    """Validate flags and run `stigmerig secrets scan`."""
    if getattr(args, "git_history", 0) < 0:
        print("[ERROR] --git-history must be >= 0", file=sys.stderr)
        return 1
    try:
        max_files = _validate_max_files_limit(getattr(args, "max_files", 10000))
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    root_path = _resolve_secrets_root(args)
    if not root_path.exists():
        print(f"[ERROR] Scan root does not exist: {root_path}", file=sys.stderr)
        return 1
    defaults = _load_leaks_rig_defaults(args, root_path)
    res = scan_secrets_in_paths(
        root=root_path,
        paths=getattr(args, "paths", None),
        staged_only=bool(getattr(args, "staged", False)),
        git_history=int(getattr(args, "git_history", 0)),
        extra_pruned_dirs=defaults["exclude_dirs"],
        sentinel_files=defaults["sentinel_files"],
        ignore_files=defaults["ignore_files"],
        extra_patterns=defaults["extra_patterns"],
        entropy=bool(getattr(args, "entropy", False)),
        max_files=max_files,
        allow_large_root=bool(getattr(args, "allow_large_root", False)),
    )
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    else:
        _print_secrets_text(res)
    return 0 if res["ok"] else 1
