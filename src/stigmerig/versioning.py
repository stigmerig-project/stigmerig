"""Pure-stdlib deterministic versioning policy, checker, and multi-file bumper."""

from __future__ import annotations

import dataclasses
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from typing import Any, Callable, Mapping, Optional, Sequence

from stigmerig.result_types import log_suppressed_error
from stigmerig.safe_io import (
    GIT_ENV_STRIP as _BASE_GIT_ENV_STRIP,
    has_ancestor_reparse_link,
    is_reparse_or_junction,
    read_regular_nonlink_text,
    run_git_bounded,
)

SCHEMES: frozenset[str] = frozenset({"semver", "calver"})
BUMP_SOURCES: frozenset[str] = frozenset({"conventional_commits", "explicit"})
PRE_1_0_POLICIES: frozenset[str] = frozenset({"conservative", "standard", "explicit"})
HUMAN_EVENTS: frozenset[str] = frozenset({"major", "minor", "1.0.0", "prerelease_finalize"})
TARGET_FORMATS: frozenset[str] = frozenset({"toml", "json", "template"})
TARGET_RENDERS: frozenset[str] = frozenset({"semver", "pep440"})
TARGET_OCCURRENCES: frozenset[str] = frozenset({"one", "all"})
PRE_LABELS: frozenset[str] = frozenset({"alpha", "beta", "rc"})
BUMP_LEVELS: frozenset[str] = frozenset({"auto", "patch", "minor", "major", "prerelease", "release"})

_TARGET_ALLOWED_KEYS: Mapping[str, frozenset[str]] = {
    "toml": frozenset({"path", "format", "table", "key", "occurrences", "render"}),
    "json": frozenset({"path", "format", "key", "occurrences", "render"}),
    "template": frozenset({"path", "format", "template", "occurrences", "render"}),
}
_DENIED_PATH_SEGMENTS: frozenset[str] = frozenset({".git", ".worktrees", ".stigmerig", ".env"})

TAG_PREFIX_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,15}$")
_SEMVER_RE: re.Pattern[str] = re.compile(
    r"^(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})(?:-(alpha|beta|rc)\.([1-9][0-9]{0,6}))?$"
)
_PEP440_PRE_RE: re.Pattern[str] = re.compile(
    r"^(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})(?:(a|b|rc)([1-9][0-9]{0,6}))?$"
)
_CALVER_RE: re.Pattern[str] = re.compile(r"^([1-9][0-9]{3})\.([1-9]|1[0-2])\.(0|[1-9][0-9]{0,6})$")
_CONV_SUBJECT_RE: re.Pattern[str] = re.compile(r"^([a-z]+)(?:\([^)]+\))?(!)?:")
_BREAKING_FOOTER_RE: re.Pattern[str] = re.compile(r"(?m)^BREAKING[ -]CHANGE:")
_DRIVE_PATH_RE: re.Pattern[str] = re.compile(r"^[A-Za-z]:")
_TOML_HEADER_RE: re.Pattern[str] = re.compile(r"^\s*\[\[?([^\[\]]+?)\]\]?\s*(?:#.*)?$")
_VERSION_CAPTURE = r"([0-9A-Za-z.+-]{1,64})"
_SENTINEL_NAME = "DO_NOT_READ_UNLESS_REQUESTED.md"
_MAX_TEMPLATE_LEN = 200
_MAX_TARGETS = 20
_MAX_NO_TAG_COMMITS = 2000
_GIT_TIMEOUT_S = 10
_PEP440_TO_SEMVER = {"a": "alpha", "b": "beta", "rc": "rc"}
_SEMVER_TO_PEP440 = {"alpha": "a", "beta": "b", "rc": "rc"}
_PRE_RANK = {"alpha": 0, "beta": 1, "rc": 2, None: 3}
_GIT_ENV_STRIP: frozenset[str] = _BASE_GIT_ENV_STRIP | frozenset({
    "GIT_PREFIX", "GIT_EXEC_PATH", "GIT_REPLACE_REF_BASE",
    "GIT_PAGER", "GIT_TEMPLATE_DIR", "GIT_CEILING_DIRECTORIES",
})


class DriftError(ValueError):
    """Raised when a target changes between staging and write (no files modified yet)."""


class RollbackError(RuntimeError):
    """Raised when post-write rollback fails to restore one or more target files."""

    def __init__(self, message: str, unrestored_paths: Sequence[str], cause: BaseException) -> None:
        super().__init__(message)
        self.unrestored_paths = tuple(unrestored_paths)
        self.__cause__ = cause


@dataclasses.dataclass(frozen=True)
class VersionTarget:
    """Single version target specification from rig.json."""

    path: str
    format: str
    table: Optional[str] = None
    key: Optional[str] = None
    template: Optional[str] = None
    occurrences: str = "one"
    render: str = "semver"


@dataclasses.dataclass(frozen=True)
class VersioningConfig:
    """Validated opt-in versioning policy loaded from rig.json."""

    scheme: str = "semver"
    tag_prefix: str = "v"
    bump_source: str = "conventional_commits"
    pre_1_0_policy: str = "conservative"
    require_human_for: tuple[str, ...] = ("major", "1.0.0")
    require_changelog_entry: bool = False
    changelog_path: str = "CHANGELOG.md"
    targets: tuple[VersionTarget, ...] = ()


@dataclasses.dataclass(frozen=True)
class ParsedVersion:
    """Structured SemVer or CalVer version value."""

    scheme: str
    major: int
    minor: int
    patch: int
    pre_label: Optional[str] = None
    pre_num: Optional[int] = None

    def sort_key(self) -> tuple[int, int, int, int, int]:
        return (self.major, self.minor, self.patch, _PRE_RANK.get(self.pre_label, 3), self.pre_num or 0)

    def base_str(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


@dataclasses.dataclass(frozen=True)
class CommitSummary:
    """Classified conventional commit counts."""

    breaking: int = 0
    feat: int = 0
    fix: int = 0
    perf: int = 0
    refactor: int = 0
    other: int = 0

    @property
    def has_releasable(self) -> bool:
        return (self.breaking + self.feat + self.fix + self.perf + self.refactor) > 0

    def suggested_level(self, current: ParsedVersion, pre_1_0_policy: str) -> str:
        if current.scheme == "calver":
            return "calver" if self.has_releasable else "none"
        if current.major == 0 and pre_1_0_policy == "conservative":
            if self.breaking:
                return "minor"
            if self.feat or self.fix or self.perf or self.refactor:
                return "patch"
            return "none"
        if self.breaking:
            return "major"
        if self.feat:
            return "minor"
        if self.fix or self.perf:
            return "patch"
        return "none"

    def rationale(self) -> str:
        parts = [f"{n}={v}" for n, v in (("breaking", self.breaking), ("feat", self.feat), ("fix", self.fix), ("perf", self.perf), ("refactor", self.refactor)) if v]
        return ", ".join(parts) if parts else "no releasable commits"


@dataclasses.dataclass(frozen=True)
class BumpPlan:
    """Deterministic next-version computation result."""

    current_version: str
    next_version: Optional[str]
    level: str
    human_required: bool
    reason: str


@dataclasses.dataclass(frozen=True)
class TargetMatch:
    """Observed state of a single version target file."""

    path: str
    format: str
    versions: tuple[str, ...]
    expected_count: int
    ok: bool
    issue: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class TargetReport:
    """Aggregated parity check result across configured or auto-detected targets."""

    ok: bool
    version: Optional[str]
    targets: tuple[TargetMatch, ...]
    changelog_ok: bool
    issues: tuple[str, ...]
    warnings: tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class StagedChange:
    """In-memory staged replacement for one target file."""

    path: Path
    rel_path: str
    old_text: str
    new_text: str
    old_sha256: str
    ws_root: Optional[Path] = None


def _is_denied_segment(part: str) -> bool:
    if part in ("", ".", "..") or part.endswith((".", " ")) or ":" in part:
        return part != "."
    low = part.rstrip(". ").lower()
    return low in _DENIED_PATH_SEGMENTS or low.startswith(".env.")


def is_unsafe_rel_path(raw: Any) -> bool:
    """Return True if raw is not a safe repo-relative path string."""
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw or ":" in raw:
        return True
    norm = raw.replace("\\", "/")
    if norm.startswith("/") or _DRIVE_PATH_RE.match(norm):
        return True
    parts = [p for p in norm.split("/") if p]
    return (not parts) or any(_is_denied_segment(p) for p in parts)


def _validate_choice(val: Any, allowed: frozenset[str], field: str) -> str:
    if not isinstance(val, str) or val not in allowed:
        raise ValueError(f"Invalid versioning.{field}: {val!r}")
    return val


def _validate_template_str(raw: Any) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > _MAX_TEMPLATE_LEN:
        raise ValueError("Invalid versioning target template length")
    if raw.count("{version}") != 1:
        raise ValueError("Invalid versioning target template: must contain exactly one {version}")
    return raw


def _parse_single_target(item: Any) -> VersionTarget:
    if not isinstance(item, Mapping):
        raise ValueError("Each versioning target must be an object")
    path = item.get("path")
    if is_unsafe_rel_path(path):
        raise ValueError(f"Unsafe versioning target path: {path!r}")
    fmt = _validate_choice(item.get("format"), TARGET_FORMATS, "targets.format")
    unknown = sorted(k for k in item if k not in _TARGET_ALLOWED_KEYS[fmt])
    if unknown:
        raise ValueError(f"Unknown key(s) in {fmt} target: {', '.join(unknown)}")
    occ = _validate_choice(item.get("occurrences", "one"), TARGET_OCCURRENCES, "targets.occurrences")
    render = _validate_choice(item.get("render", "semver"), TARGET_RENDERS, "targets.render")
    table, key, tmpl = item.get("table"), item.get("key"), item.get("template")
    if fmt == "toml" and (not isinstance(table, str) or not table.strip() or not isinstance(key, str) or not key.strip()):
        raise ValueError("TOML target requires non-empty table and key")
    if fmt == "json" and (not isinstance(key, str) or not key.strip()):
        raise ValueError("JSON target requires non-empty key")
    if fmt == "template":
        tmpl = _validate_template_str(tmpl)
    return VersionTarget(path=str(path), format=fmt, table=table, key=key, template=tmpl, occurrences=occ, render=render)


def _parse_human_events(raw_events: Any) -> tuple[str, ...]:
    if not isinstance(raw_events, list):
        raise ValueError("versioning.require_human_for must be a list")
    out: list[str] = []
    for item in raw_events:
        ev = _validate_choice(item, HUMAN_EVENTS, "require_human_for")
        if ev not in out:
            out.append(ev)
    return tuple(out)


def load_versioning_config(raw_rig: Mapping[str, Any]) -> Optional[VersioningConfig]:
    """Load and validate optional rig.json versioning block; return None if absent."""
    block = raw_rig.get("versioning")
    if block is None:
        return None
    if not isinstance(block, Mapping):
        raise ValueError("versioning must be a JSON object")
    scheme = _validate_choice(block.get("scheme", "semver"), SCHEMES, "scheme")
    prefix = block.get("tag_prefix", "v")
    if not isinstance(prefix, str) or (prefix and not TAG_PREFIX_RE.fullmatch(prefix)):
        raise ValueError(f"Invalid versioning.tag_prefix: {prefix!r}")
    source = _validate_choice(block.get("bump_source", "conventional_commits"), BUMP_SOURCES, "bump_source")
    pre_policy = _validate_choice(block.get("pre_1_0_policy", "conservative"), PRE_1_0_POLICIES, "pre_1_0_policy")
    human_for = _parse_human_events(block.get("require_human_for", ["major", "1.0.0"]))
    req_cl = block.get("require_changelog_entry", False)
    if not isinstance(req_cl, bool):
        raise ValueError("versioning.require_changelog_entry must be boolean")
    cl_path = block.get("changelog_path", "CHANGELOG.md")
    if is_unsafe_rel_path(cl_path):
        raise ValueError(f"Unsafe versioning.changelog_path: {cl_path!r}")
    raw_targets = block.get("targets")
    targets: list[VersionTarget] = []
    if raw_targets is not None:
        if not isinstance(raw_targets, list) or len(raw_targets) > _MAX_TARGETS:
            raise ValueError(f"versioning.targets must be a list with at most {_MAX_TARGETS} items")
        targets = [_parse_single_target(t) for t in raw_targets]
    return VersioningConfig(
        scheme=scheme, tag_prefix=prefix, bump_source=source, pre_1_0_policy=pre_policy,
        require_human_for=human_for, require_changelog_entry=req_cl,
        changelog_path=str(cl_path), targets=tuple(targets),
    )


def parse_version(raw: str, scheme: str = "semver", *, allow_pep440: bool = False) -> ParsedVersion:
    """Parse raw version string under semver or calver; raise ValueError if invalid."""
    if not isinstance(raw, str):
        raise ValueError(f"Version must be string: {raw!r}")
    text = raw.strip()
    if scheme == "calver":
        m = _CALVER_RE.fullmatch(text)
        if not m:
            raise ValueError(f"Invalid CalVer version: {raw!r}")
        return ParsedVersion("calver", int(m.group(1)), int(m.group(2)), int(m.group(3)))
    m = _SEMVER_RE.fullmatch(text)
    if m:
        pre_num = int(m.group(5)) if m.group(5) else None
        return ParsedVersion("semver", int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4), pre_num)
    if allow_pep440:
        mp = _PEP440_PRE_RE.fullmatch(text)
        if mp:
            label = _PEP440_TO_SEMVER.get(mp.group(4)) if mp.group(4) else None
            pre_num = int(mp.group(5)) if mp.group(5) else None
            return ParsedVersion("semver", int(mp.group(1)), int(mp.group(2)), int(mp.group(3)), label, pre_num)
    raise ValueError(f"Invalid SemVer version: {raw!r}")


def render_version(version: ParsedVersion, style: str = "semver") -> str:
    """Render ParsedVersion in semver or pep440 form."""
    base = version.base_str()
    if version.scheme == "calver" or not version.pre_label or version.pre_num is None:
        return base
    if style == "pep440":
        return f"{base}{_SEMVER_TO_PEP440[version.pre_label]}{version.pre_num}"
    return f"{base}-{version.pre_label}.{version.pre_num}"


def classify_commits(records: Sequence[tuple[str, str, str]]) -> CommitSummary:
    """Classify (sha, subject, body) commit tuples using Conventional Commits."""
    breaking = feat = fix = perf = refactor = other = 0
    for _sha, subject, body in records:
        subj = subject.strip()
        m = _CONV_SUBJECT_RE.match(subj)
        ctype = m.group(1) if m else ""
        is_brk = bool((m and m.group(2) == "!") or _BREAKING_FOOTER_RE.search(body or ""))
        if is_brk:
            breaking += 1
        elif ctype == "feat":
            feat += 1
        elif ctype == "fix":
            fix += 1
        elif ctype == "perf":
            perf += 1
        elif ctype == "refactor":
            refactor += 1
        else:
            other += 1
    return CommitSummary(breaking, feat, fix, perf, refactor, other)


def _needs_human(current: ParsedVersion, target: ParsedVersion, level: str, config: VersioningConfig) -> bool:
    if level in config.require_human_for:
        return True
    if "1.0.0" in config.require_human_for and current.major == 0 and target.major >= 1:
        return True
    if "prerelease_finalize" in config.require_human_for and level == "release" and current.pre_label is not None:
        return True
    return False


def _bump_semver_target(current: ParsedVersion, level: str, pre_label: str) -> ParsedVersion:
    if level == "major":
        return ParsedVersion("semver", current.major + 1, 0, 0)
    if level == "minor":
        return ParsedVersion("semver", current.major, current.minor + 1, 0)
    if level == "patch":
        return ParsedVersion("semver", current.major, current.minor, current.patch + 1)
    if level == "release":
        return ParsedVersion("semver", current.major, current.minor, current.patch)
    if level == "prerelease":
        if pre_label not in PRE_LABELS:
            raise ValueError(f"Invalid prerelease label: {pre_label!r}")
        if current.pre_label == pre_label and current.pre_num is not None:
            return ParsedVersion("semver", current.major, current.minor, current.patch, pre_label, current.pre_num + 1)
        if current.pre_label is not None:
            return ParsedVersion("semver", current.major, current.minor, current.patch, pre_label, 1)
        return ParsedVersion("semver", current.major, current.minor, current.patch + 1, pre_label, 1)
    raise ValueError(f"Unsupported bump level: {level!r}")


def _resolve_level(current: ParsedVersion, src: CommitSummary | str, config: VersioningConfig) -> tuple[str, str]:
    if isinstance(src, str):
        if src == "auto":
            raise ValueError("level required")
        return src, f"explicit --level {src}"
    if config.bump_source == "explicit" or (current.major == 0 and config.pre_1_0_policy == "explicit"):
        raise ValueError("level required")
    return src.suggested_level(current, config.pre_1_0_policy), src.rationale()


def compute_next_version(
    current: ParsedVersion,
    summary_or_level: CommitSummary | str,
    config: VersioningConfig,
    *,
    pre_label: str = "rc",
    now: Optional[datetime] = None,
) -> BumpPlan:
    """Compute the next version string and human-hold requirement."""
    cur_str = render_version(current, "semver")
    level, reason = _resolve_level(current, summary_or_level, config)
    if level == "none":
        return BumpPlan(cur_str, None, "none", False, reason)
    if config.scheme == "calver":
        clock = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        micro = (current.patch + 1) if (current.major == clock.year and current.minor == clock.month) else 0
        nxt = ParsedVersion("calver", clock.year, clock.month, micro)
        return BumpPlan(cur_str, render_version(nxt, "semver"), "calver", False, reason)
    nxt = _bump_semver_target(current, level, pre_label)
    return BumpPlan(cur_str, render_version(nxt, "semver"), level, _needs_human(current, nxt, level, config), reason)


def resolve_safe_target_path(ws_root: Path, rel_path: str) -> Path:
    """Validate repo containment, denied segments, ancestor links, and sentinel files."""
    if is_unsafe_rel_path(rel_path):
        raise ValueError(f"Unsafe target path: {rel_path!r}")
    root_res = ws_root.resolve()
    candidate = root_res / rel_path
    if has_ancestor_reparse_link(candidate) or is_reparse_or_junction(candidate):
        raise ValueError(f"Symlink or junction blocked: {rel_path}")
    resolved = candidate.resolve()
    if not resolved.is_relative_to(root_res):
        raise ValueError(f"Target escapes workspace root: {rel_path}")
    for part in resolved.relative_to(root_res).parts:
        if _is_denied_segment(part):
            raise ValueError(f"Denied target path segment: {rel_path}")
    cur = resolved.parent
    while cur.is_relative_to(root_res):
        if (cur / _SENTINEL_NAME).exists():
            raise ValueError(f"Sentinel directory blocked ({_SENTINEL_NAME}): {rel_path}")
        if cur == root_res:
            break
        cur = cur.parent
    return resolved


def _read_safe_text(ws_root: Path, rel_path: str) -> tuple[Path, str]:
    resolved = resolve_safe_target_path(ws_root, rel_path)
    return resolved, read_regular_nonlink_text(resolved, errors="strict")


def _split_line_eol(raw_line: str) -> tuple[str, str]:
    if raw_line.endswith("\r\n"):
        return raw_line[:-2], "\r\n"
    if raw_line.endswith("\n"):
        return raw_line[:-1], "\n"
    return raw_line, ""


def _update_multiline_quote(body: str, active: Optional[str]) -> Optional[str]:
    idx = 0
    while idx < len(body):
        if active is None:
            if body[idx] == "#":
                return None
            if body[idx:idx + 3] in ('"""', "'''"):
                active = body[idx:idx + 3]
                idx += 3
                continue
        elif active == '"""' and body[idx] == "\\" and idx + 1 < len(body):
            idx += 2
            continue
        elif body[idx:idx + 3] == active:
            active = None
            idx += 3
            continue
        idx += 1
    return active


def _normalize_toml_table(name: str) -> str:
    return ".".join(part.strip() for part in name.split("."))


def _scan_toml_matches(lines: Sequence[str], table: str, key: str) -> tuple[list[tuple[int, re.Match[str], str]], Optional[str]]:
    in_table, seen_table, ml_quote = False, 0, None
    target_table = _normalize_toml_table(table)
    hits: list[tuple[int, re.Match[str], str]] = []
    key_re = re.compile(rf'^(\s*{re.escape(key)}\s*=\s*)(["\'])([^"\']+)\2(.*)$')
    for idx, raw_line in enumerate(lines):
        body, eol = _split_line_eol(raw_line)
        if ml_quote is not None:
            ml_quote = _update_multiline_quote(body, ml_quote)
            continue
        hm = _TOML_HEADER_RE.match(body)
        if hm:
            is_array = body.lstrip().startswith("[[")
            in_table = (not is_array) and (_normalize_toml_table(hm.group(1)) == target_table)
            if in_table:
                seen_table += 1
            continue
        if in_table:
            km = key_re.match(body)
            if km:
                hits.append((idx, km, eol))
        ml_quote = _update_multiline_quote(body, None)
    if seen_table > 1:
        return [], f"duplicate TOML table [{table}]"
    if len(hits) > 1:
        return [], f"duplicate TOML key [{table}].{key}"
    return hits, None


def _extract_toml(text: str, target: VersionTarget) -> tuple[list[str], Optional[str]]:
    hits, err = _scan_toml_matches(text.splitlines(keepends=True), target.table or "", target.key or "")
    if err:
        return [], err
    if not hits:
        return [], f"TOML [{target.table}].{target.key} not found"
    return [hits[0][1].group(3)], None


def _replace_toml(text: str, target: VersionTarget, rendered: str) -> str:
    lines = text.splitlines(keepends=True)
    hits, err = _scan_toml_matches(lines, target.table or "", target.key or "")
    if err or not hits:
        raise ValueError(err or f"TOML [{target.table}].{target.key} not found in {target.path}")
    idx, km, eol = hits[0]
    lines[idx] = f"{km.group(1)}{km.group(2)}{rendered}{km.group(2)}{km.group(4)}{eol}"
    return "".join(lines)


def _reject_dup_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key '{k}'")
        out[k] = v
    return out


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"non-standard JSON constant '{val}'")


def _parse_json_strict(text: str) -> dict[str, Any]:
    doc = json.loads(text, object_pairs_hook=_reject_dup_json_pairs, parse_constant=_reject_json_constant)
    if not isinstance(doc, dict):
        raise ValueError("JSON root must be an object")
    return doc


def _skip_json_ws(text: str, idx: int, extra: str = "") -> int:
    skip = " \t\r\n" + extra
    n = len(text)
    while idx < n and text[idx] in skip:
        idx += 1
    return idx


def _find_top_json_value_span(text: str, target_key: str) -> tuple[int, int]:
    dec = json.JSONDecoder()
    i = _skip_json_ws(text, 0)
    if i >= len(text) or text[i] != "{":
        raise ValueError("JSON root must be an object")
    i += 1
    while (i := _skip_json_ws(text, i, ",")) < len(text) and text[i] != "}":
        key, after_k = dec.raw_decode(text, i)
        i = _skip_json_ws(text, after_k)
        if i >= len(text) or text[i] != ":":
            raise ValueError("invalid JSON object syntax")
        v_start = _skip_json_ws(text, i + 1)
        val, v_end = dec.raw_decode(text, v_start)
        if key == target_key:
            if not isinstance(val, str):
                raise ValueError(f"JSON key '{target_key}' is not a string")
            return v_start, v_end
        i = v_end
    raise ValueError(f"JSON key '{target_key}' not found at top level")


def _extract_json(text: str, target: VersionTarget) -> tuple[list[str], Optional[str]]:
    try:
        doc = _parse_json_strict(text)
    except ValueError as exc:
        return [], f"invalid JSON: {exc}"
    val = doc.get(target.key or "")
    if not isinstance(val, str):
        return [], f"JSON key '{target.key}' missing or non-string"
    return [val], None


def _replace_json(text: str, target: VersionTarget, rendered: str) -> str:
    _, err = _extract_json(text, target)
    if err:
        raise ValueError(err)
    start, end = _find_top_json_value_span(text, target.key or "")
    return f"{text[:start]}{json.dumps(rendered)}{text[end:]}"


def _template_regex(template: str) -> re.Pattern[str]:
    prefix, suffix = template.split("{version}", 1)
    tail = re.escape(suffix) if suffix else r"(?![0-9A-Za-z._+/:!-])"
    return re.compile(f"({re.escape(prefix)}){_VERSION_CAPTURE}({tail})")


def _extract_template(text: str, target: VersionTarget) -> tuple[list[str], Optional[str]]:
    pat = _template_regex(target.template or "{version}")
    matches = [m.group(2) for m in pat.finditer(text)]
    if not matches:
        return [], "zero template matches"
    if target.occurrences == "one" and len(matches) != 1:
        return matches, f"expected 1 match, found {len(matches)}"
    if len(set(matches)) > 1:
        return matches, f"inconsistent matches: {sorted(set(matches))}"
    return matches, None


def _replace_template(text: str, target: VersionTarget, rendered: str) -> str:
    vals, err = _extract_template(text, target)
    if err or not vals:
        raise ValueError(err or f"Template mismatch in {target.path}")
    pat = _template_regex(target.template or "{version}")
    new_text, count = pat.subn(lambda m: f"{m.group(1)}{rendered}{m.group(3)}", text)
    if target.occurrences == "one" and count != 1:
        raise ValueError(f"Expected 1 template replacement in {target.path}, got {count}")
    return new_text


def _autodetect_targets(ws_root: Path) -> tuple[list[VersionTarget], list[str]]:
    targets: list[VersionTarget] = []
    warnings: list[str] = []
    if (ws_root / "pyproject.toml").is_file():
        targets.append(VersionTarget("pyproject.toml", "toml", table="project", key="version", render="pep440"))
    if (ws_root / "package.json").is_file():
        targets.append(VersionTarget("package.json", "json", key="version"))
    cargo = ws_root / "Cargo.toml"
    if cargo.is_file():
        _, ctext = _read_safe_text(ws_root, "Cargo.toml")
        ws_target = VersionTarget("Cargo.toml", "toml", table="workspace.package", key="version")
        _, ws_err = _extract_toml(ctext, ws_target)
        if ws_err is None:
            targets.append(ws_target)
        elif re.search(r"(?m)^\s*version\.workspace\s*=\s*true\b", ctext):
            warnings.append("Skipped Cargo.toml: version.workspace = true")
        else:
            targets.append(VersionTarget("Cargo.toml", "toml", table="package", key="version"))
    if (ws_root / "VERSION").is_file():
        targets.append(VersionTarget("VERSION", "template", template="{version}"))
    return targets, warnings


def _normalize_extracted(raw: str, target: VersionTarget, scheme: str) -> str:
    parsed = parse_version(raw, scheme, allow_pep440=(target.render == "pep440"))
    return render_version(parsed, "semver")


def check_changelog_entry(ws_root: Path, config: VersioningConfig, version: str) -> bool:
    """Return True if changelog contains a ## [X.Y.Z] heading for version."""
    try:
        _, text = _read_safe_text(ws_root, config.changelog_path)
    except ValueError:
        return False
    return bool(re.search(rf"(?m)^## \[{re.escape(version)}\](?:\s|$)", text))


def _inspect_target(ws_root: Path, target: VersionTarget, scheme: str) -> TargetMatch:
    _, text = _read_safe_text(ws_root, target.path)
    extract_fn = _extract_toml if target.format == "toml" else (_extract_json if target.format == "json" else _extract_template)
    vals, err = extract_fn(text, target)
    if err:
        return TargetMatch(target.path, target.format, tuple(vals), len(vals), False, err)
    try:
        norm = tuple(_normalize_extracted(x, target, scheme) for x in vals)
    except ValueError as exc:
        return TargetMatch(target.path, target.format, tuple(vals), len(vals), False, str(exc))
    if len(set(norm)) > 1:
        return TargetMatch(target.path, target.format, norm, len(norm), False, "inconsistent versions in file")
    return TargetMatch(target.path, target.format, norm, len(norm), True, None)


def check_version_targets(ws_root: Path, config: VersioningConfig) -> TargetReport:
    """Check parity across configured or auto-detected version targets."""
    targets = list(config.targets)
    warnings: list[str] = []
    if not targets:
        targets, warnings = _autodetect_targets(ws_root)
    if not targets:
        return TargetReport(False, None, (), not config.require_changelog_entry, ("no version targets found",), tuple(warnings))
    matches = [_inspect_target(ws_root, t, config.scheme) for t in targets]
    issues = [f"{m.path}: {m.issue}" for m in matches if not m.ok]
    canonical = sorted({m.versions[0] for m in matches if m.ok and m.versions})
    if len(canonical) > 1:
        issues.append(f"version drift across targets: {canonical}")
    version = canonical[0] if len(canonical) == 1 else None
    cl_ok = True
    if config.require_changelog_entry and version is not None:
        cl_ok = check_changelog_entry(ws_root, config, version)
        if not cl_ok:
            issues.append(f"missing changelog entry ## [{version}] in {config.changelog_path}")
    return TargetReport(not issues, version, tuple(matches), cl_ok, tuple(issues), tuple(warnings))


def stage_version_bump(ws_root: Path, config: VersioningConfig, new_version: str) -> list[StagedChange]:
    """Build in-memory StagedChange list without modifying any file on disk."""
    parsed = parse_version(new_version, config.scheme)
    root_res = ws_root.resolve()
    targets = list(config.targets)
    if not targets:
        targets, _ = _autodetect_targets(root_res)
    if not targets:
        raise ValueError("No version targets found")
    seen_paths: set[str] = set()
    staged: list[StagedChange] = []
    for target in sorted(targets, key=lambda t: t.path):
        resolved, old_text = _read_safe_text(root_res, target.path)
        norm_key = os.path.normcase(str(resolved))
        if norm_key in seen_paths:
            raise ValueError(f"Duplicate target file resolved: {target.path}")
        seen_paths.add(norm_key)
        rendered = render_version(parsed, target.render)
        replace_fn = _replace_toml if target.format == "toml" else (_replace_json if target.format == "json" else _replace_template)
        new_text = replace_fn(old_text, target, rendered)
        sha = hashlib.sha256(old_text.encode("utf-8")).hexdigest()
        staged.append(StagedChange(resolved, target.path, old_text, new_text, sha, ws_root=root_res))
    return staged


def _atomic_replace_text(path: Path, text: str) -> None:
    try:
        prev_mode: Optional[int] = stat.S_IMODE(os.lstat(path).st_mode)
    except OSError:
        prev_mode = None
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.tmp.")
    try:
        if prev_mode is not None and hasattr(os, "fchmod"):
            os.fchmod(fd, prev_mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError as exc:
            log_suppressed_error("versioning.unlink_tmp", exc)
        raise


def _verify_staged_safe(ch: StagedChange) -> Path:
    if ch.ws_root is not None:
        return resolve_safe_target_path(ch.ws_root, ch.rel_path)
    if has_ancestor_reparse_link(ch.path) or is_reparse_or_junction(ch.path):
        raise ValueError(f"Symlink or junction blocked: {ch.rel_path}")
    return ch.path


def _restore_written(written: Sequence[StagedChange]) -> list[str]:
    failed: list[str] = []
    for ch in reversed(written):
        try:
            safe_p = _verify_staged_safe(ch)
            _atomic_replace_text(safe_p, ch.old_text)
        except (OSError, ValueError):
            failed.append(ch.rel_path)
    return failed


def apply_staged_changes(changes: Sequence[StagedChange], *, on_commit: Optional[Callable[[], None]] = None) -> None:
    """Re-verify path safety and SHA-256 before each write, rollback atomically on failure."""
    ordered = sorted(changes, key=lambda c: c.rel_path)
    for ch in ordered:
        safe_p = _verify_staged_safe(ch)
        current = read_regular_nonlink_text(safe_p, errors="strict")
        if hashlib.sha256(current.encode("utf-8")).hexdigest() != ch.old_sha256:
            raise DriftError(f"Target drifted before write: {ch.rel_path}")
    written: list[StagedChange] = []
    try:
        for ch in ordered:
            safe_p = _verify_staged_safe(ch)
            current = read_regular_nonlink_text(safe_p, errors="strict")
            if hashlib.sha256(current.encode("utf-8")).hexdigest() != ch.old_sha256:
                raise DriftError(f"Target drifted during write: {ch.rel_path}")
            _atomic_replace_text(safe_p, ch.new_text)
            written.append(ch)
        if on_commit is not None:
            on_commit()
    except Exception as exc:
        unrestored = _restore_written(written)
        if unrestored:
            raise RollbackError(f"Rollback incomplete for: {', '.join(unrestored)}", unrestored, exc) from exc
        raise


def _clean_git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in _GIT_ENV_STRIP and not k.startswith("GIT_CONFIG")}


def _run_git(ws_root: Path, *args: str) -> str:
    try:
        proc = run_git_bounded(args, ws_root, timeout=_GIT_TIMEOUT_S)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"git command error: {type(exc).__name__}") from exc
    if proc.returncode != 0:
        raise ValueError(f"git command failed: {(proc.stderr or proc.stdout).strip()[:200]}")
    return proc.stdout


def discover_last_tag(ws_root: Path, config: VersioningConfig) -> Optional[str]:
    """Return the highest matching version tag by scheme precedence, or None."""
    out = _run_git(ws_root, "tag", "--list", "--", f"{config.tag_prefix}*")
    best: Optional[tuple[tuple[int, int, int, int, int], str]] = None
    for line in out.splitlines():
        tag = line.strip()
        if not tag or (config.tag_prefix and not tag.startswith(config.tag_prefix)):
            continue
        ver_part = tag[len(config.tag_prefix):]
        try:
            parsed = parse_version(ver_part, config.scheme)
        except ValueError:
            continue
        cand = (parsed.sort_key(), tag)
        if best is None or cand[0] > best[0]:
            best = cand
    return best[1] if best else None


def read_commits_since(ws_root: Path, last_tag: Optional[str]) -> list[tuple[str, str, str]]:
    """Read non-merge commits since last_tag using NUL-terminated framing."""
    args = ["--no-replace-objects", "log", "-z", "--no-merges", "--format=%H%n%s%n%b"]
    if last_tag:
        if last_tag.startswith("-") or ".." in last_tag or "\x00" in last_tag:
            raise ValueError(f"Unsafe tag ref: {last_tag!r}")
        args.extend(["--end-of-options", f"{last_tag}..HEAD", "--"])
    else:
        args.extend(["-n", str(_MAX_NO_TAG_COMMITS), "--end-of-options", "HEAD", "--"])
    raw = _run_git(ws_root, *args)
    records: list[tuple[str, str, str]] = []
    for chunk in raw.split("\x00"):
        if not chunk:
            continue
        lines = chunk.split("\n", 2)
        sha = lines[0].strip() if len(lines) > 0 else ""
        subj = lines[1].strip() if len(lines) > 1 else ""
        body = lines[2].strip() if len(lines) > 2 else ""
        if sha:
            records.append((sha, subj, body))
    return records


def _read_audit_head_hash(rig_dir: Optional[Path]) -> str:
    if rig_dir is None:
        return ""
    audit_db = rig_dir / "audit.db"
    if not audit_db.is_file() or is_reparse_or_junction(audit_db):
        return ""
    from contextlib import closing
    import sqlite3

    try:
        ro_uri = f"file:{audit_db.resolve().as_posix()}?mode=ro"
        with closing(sqlite3.connect(ro_uri, uri=True)) as conn:
            row = conn.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            return str(row[0]) if row and row[0] else ""
    except sqlite3.DatabaseError:
        return ""


def _read_project_version(repo_root: Path) -> str:
    pyproj = repo_root / "pyproject.toml"
    if not pyproj.is_file():
        return "0.0.0"
    m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', pyproj.read_text(encoding="utf-8", errors="replace"))
    return m.group(1) if m else "0.0.0"


def _collect_manifest_files(repo_root: Path) -> list[dict[str, str]]:
    candidates: list[Path] = []
    pyproj = repo_root / "pyproject.toml"
    if pyproj.is_file():
        candidates.append(pyproj)
    src_pkg = repo_root / "src" / "stigmerig"
    if src_pkg.is_dir():
        candidates.extend(sorted(src_pkg.glob("*.py")))
    items: list[dict[str, str]] = []
    for p in sorted(set(candidates)):
        items.append({
            "path": p.relative_to(repo_root).as_posix(),
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
        })
    return items


def build_release_manifest(
    repo_root: Path | str,
    witness_path: Optional[Path | str] = None,
    rig_dir: Optional[Path | str] = None,
) -> dict[str, Any]:
    """Build a deterministic stdlib SHA-256 release manifest (<8192 bytes)."""
    root = Path(repo_root).resolve()
    eff_rig = Path(rig_dir) if rig_dir is not None else (root / ".stigmerig")
    head_sha = _run_git(root, "rev-parse", "HEAD").strip()
    tree_sha = _run_git(root, "rev-parse", "HEAD^{tree}").strip()
    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "version": _read_project_version(root),
        "head_sha": head_sha,
        "tree_sha": tree_sha,
        "files": _collect_manifest_files(root),
        "audit_head_hash": _read_audit_head_hash(eff_rig),
    }
    if witness_path is not None:
        wp = Path(witness_path)
        if not wp.is_file() or is_reparse_or_junction(wp):
            raise ValueError(f"Missing or unsafe witness file: {wp}")
        if wp.stat().st_size > 1024 * 1024:
            raise ValueError(f"Witness file exceeds 1 MiB limit: {wp}")
        manifest["witness_sha256"] = hashlib.sha256(wp.read_bytes()).hexdigest()
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(raw) >= 8192:
        raise ValueError(f"Release manifest exceeds 8192 byte cap ({len(raw)} bytes)")
    return manifest


def add_version_parser(subparsers: Any) -> None:
    """Register `stigmerig version` subcommands (`check`, `next`, `bump`)."""
    p_ver = subparsers.add_parser("version", help="Check, compute, and deterministically bump versions")
    ver_sub = p_ver.add_subparsers(dest="subcommand", required=True)

    p_chk = ver_sub.add_parser("check", help="Verify version parity across configured targets")
    p_chk.add_argument("--json", action="store_true", default=False, help="Emit structured JSON")

    p_nxt = ver_sub.add_parser("next", help="Compute next deterministic version from git commits")
    p_nxt.add_argument("--level", choices=sorted(BUMP_LEVELS), default="auto", help="Explicit bump level")
    p_nxt.add_argument("--pre", choices=sorted(PRE_LABELS), default="rc", help="Prerelease label")
    p_nxt.add_argument("--json", action="store_true", default=False, help="Emit structured JSON")

    p_bmp = ver_sub.add_parser("bump", help="Preview (dry-run default) or apply version bump across targets")
    p_bmp.add_argument("--level", choices=sorted(BUMP_LEVELS), default="auto", help="Bump level")
    p_bmp.add_argument("--pre", choices=sorted(PRE_LABELS), default="rc", help="Prerelease label")
    p_bmp.add_argument("--dry-run", action="store_true", default=False, help="Preview without writing files")
    p_bmp.add_argument("--apply", action="store_true", default=False, help="Apply staged changes and write audit entry")
    p_bmp.add_argument("--confirm-major", action="store_true", default=False, help="Acknowledge human-hold bump")
    p_bmp.add_argument("--task", default=None, help="Optional task ID for audit ledger entry")
    p_bmp.add_argument("--json", action="store_true", default=False, help="Emit structured JSON")

    p_man = ver_sub.add_parser("manifest", help="Emit deterministic SHA-256 release manifest (<8192 bytes)")
    p_man.add_argument("--output", default=None, help="Optional output file path for manifest JSON")
    p_man.add_argument("--witness", default=None, help="Optional signed audit witness JSON to hash")
    p_man.add_argument("--json", action="store_true", default=False, help="Emit structured JSON")


def format_version_cowan_text(lines: Sequence[str]) -> str:
    """Sanitize and cap plain-text CLI output to Cowan <= 4 lines."""
    from stigmerig.term_sanitize import sanitize_cowan_text

    return "\n".join(sanitize_cowan_text(ln) for ln in list(lines)[:4])
