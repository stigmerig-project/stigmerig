"""High-speed polyglot trap walker, precompiled matcher, and fail-closed scan cache."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

CACHE_SCHEMA_VERSION: int = 1
_MAX_WALK_DEPTH: int = 64
MAX_VIOLATIONS_PER_FILE: int = 500
_LINK_REPARSE_TAGS: frozenset[int] = frozenset({
    getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C),
    getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003),
})


def _is_link(path: Path) -> bool:
    """Return True if path is a symbolic link or Windows junction."""
    if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or (getattr(st, "st_reparse_tag", 0) in _LINK_REPARSE_TAGS)


def compute_registry_sha(registry_paths: Sequence[Path]) -> str:
    """Return deterministic SHA-256 over all active trap registry files."""
    hasher = hashlib.sha256()
    for reg_path in sorted((Path(p) for p in registry_paths), key=lambda p: str(p)):
        try:
            data = reg_path.read_bytes()
        except OSError:
            data = b""
        hasher.update(str(reg_path).encode("utf-8", errors="replace"))
        hasher.update(b"\x00")
        hasher.update(data)
        hasher.update(b"\x00")
    return hasher.hexdigest()


def compute_config_sha(rig_dir: Optional[Path]) -> str:
    """Return SHA-256 of rig.json or empty marker when absent."""
    if rig_dir is None:
        return ""
    cfg_path = Path(rig_dir) / "rig.json"
    try:
        return hashlib.sha256(cfg_path.read_bytes()).hexdigest()
    except OSError:
        return ""


def load_scan_cache(
    cache_path: Path,
    registry_sha: str,
    packs_key: str,
    config_sha: str,
) -> Dict[str, Any]:
    """Load scan cache fail-closed: return {} on symlink, error, or key mismatch."""
    c_path = Path(cache_path)
    if _is_link(c_path) or not c_path.is_file():
        return {}
    try:
        from stigmerig.safe_io import read_regular_nonlink_json

        raw = read_regular_nonlink_json(c_path)
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    if (
        raw.get("version") != CACHE_SCHEMA_VERSION
        or raw.get("registry_sha256") != registry_sha
        or raw.get("packs_key") != packs_key
        or raw.get("config_sha256") != config_sha
        or not isinstance(raw.get("files"), dict)
    ):
        return {}
    return raw["files"]


def _atomic_write_json(
    target_path: Path,
    payload: Mapping[str, Any],
    prefix: str,
    *,
    indent: Optional[int] = None,
    trailing_newline: bool = False,
) -> None:
    """Persist JSON atomically via sibling temp file and os.replace, refusing links."""
    c_path = Path(target_path)
    if any(_is_link(p) for p in (c_path, *c_path.parents)):
        raise OSError(f"Refusing to write cache through link: {c_path}")
    c_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=str(c_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            if indent is not None:
                json.dump(payload, fh, indent=indent)
            else:
                json.dump(payload, fh, separators=(",", ":"))
            if trailing_newline:
                fh.write("\n")
        for attempt in range(6):
            try:
                os.replace(tmp_name, c_path)
                break
            except PermissionError:
                if attempt == 5:
                    raise
                time.sleep(0.01 * (attempt + 1))
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def save_scan_cache(
    cache_path: Path,
    key_meta: Mapping[str, str],
    entries: Mapping[str, Any],
) -> None:
    """Persist scan cache atomically via sibling temp file and os.replace."""
    payload = {
        "version": CACHE_SCHEMA_VERSION,
        "registry_sha256": key_meta.get("registry_sha", ""),
        "packs_key": key_meta.get("packs_key", ""),
        "config_sha256": key_meta.get("config_sha", ""),
        "files": dict(entries),
    }
    _atomic_write_json(cache_path, payload, ".scan_cache.")


def load_gate_scan_cache(
    cache_path: Path,
    registry_sha: str,
    config_sha: str,
    scanner_version: str,
) -> Dict[str, Any]:
    """Load incremental SHA-256 gate scan cache fail-closed."""
    c_path = Path(cache_path)
    if _is_link(c_path) or _is_link(c_path.parent) or not c_path.is_file():
        return {}
    try:
        from stigmerig.safe_io import read_regular_nonlink_json

        raw = read_regular_nonlink_json(c_path)
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    if (
        raw.get("version") != CACHE_SCHEMA_VERSION
        or raw.get("registry_sha256") != registry_sha
        or raw.get("config_sha256") != config_sha
        or raw.get("scanner_version") != scanner_version
        or not isinstance(raw.get("files"), dict)
    ):
        return {}
    return raw["files"]


def save_gate_scan_cache(
    cache_path: Path,
    key_meta: Mapping[str, str],
    entries: Mapping[str, Any],
) -> None:
    """Persist incremental SHA-256 gate scan cache atomically."""
    payload = {
        "version": CACHE_SCHEMA_VERSION,
        "registry_sha256": key_meta.get("registry_sha", ""),
        "config_sha256": key_meta.get("config_sha", ""),
        "scanner_version": key_meta.get("scanner_version", ""),
        "files": dict(entries),
    }
    _atomic_write_json(cache_path, payload, ".gate_scan_cache.")


def _compile_glob_group(
    target_globs: Sequence[Any],
    compile_glob_fn: Callable[[str], re.Pattern[str]],
) -> Tuple[List[Tuple[str, re.Pattern[str]]], List[Tuple[str, re.Pattern[str]]], bool]:
    """Split target_globs into compiled include/exclude pairs and test-negation flag."""
    inc: List[Tuple[str, re.Pattern[str]]] = []
    exc: List[Tuple[str, re.Pattern[str]]] = []
    negates_tests = False
    for raw in target_globs:
        g = str(raw).strip()
        if not g:
            continue
        is_neg = g.startswith("!")
        pat_str = g[1:].strip() if is_neg else g
        norm_pat = pat_str.replace("\\", "/")
        while norm_pat.startswith("./"):
            norm_pat = norm_pat[2:]
        entry = (norm_pat, compile_glob_fn(norm_pat))
        if is_neg:
            exc.append(entry)
            if "test" in g.lower() or "bench" in g.lower():
                negates_tests = True
        else:
            inc.append(entry)
    return inc, exc, negates_tests


def prepare_traps(
    traps: Sequence[Mapping[str, Any]],
    hooks: Mapping[str, Any],
) -> List[Dict[str, Any]]:
    """Precompile regexes, MULTILINE prefilters, and glob matchers once per scan."""
    compile_rx = hooks["compile_regex"]
    compile_glob = hooks["compile_glob"]
    extract_meta = hooks["extract_meta"]
    prepared: List[Dict[str, Any]] = []
    for trap in traps:
        pattern = str(trap.get("trigger_pattern") or "")
        match_mode = str(trap.get("match_mode") or "line")
        compiled = compile_rx(pattern, match_mode)
        if compiled is None:
            continue
        raw_globs = trap.get("target_globs")
        globs = raw_globs if isinstance(raw_globs, list) else ()
        inc, exc, neg_tests = _compile_glob_group(globs, compile_glob)
        use_ml_pre = match_mode != "multiline" and ("\\A" not in pattern and "\\Z" not in pattern)
        compiled_ml = compile_rx(pattern, "multiline") if use_ml_pre else None
        tid, title, domain, forbidden, remediation = extract_meta(trap)
        prepared.append({
            "trap_id": tid or "TRAP-UNKNOWN",
            "title": title,
            "domain": domain,
            "forbidden": forbidden,
            "remediation": remediation,
            "match_mode": match_mode,
            "compiled": compiled,
            "compiled_ml": compiled_ml,
            "inc_globs": inc,
            "exc_globs": exc,
            "negates_tests": neg_tests,
            "is_rust_target": _has_rust_include(globs),
        })
    return prepared


def _has_rust_include(globs: Sequence[Any]) -> bool:
    return any(
        str(g).strip().lower().endswith(".rs")
        for g in globs
        if not str(g).strip().startswith("!")
    )


def _glob_match_one(
    rel_ctx: Tuple[str, int, str, bool],
    norm_pat: str,
    rx: re.Pattern[str],
    compile_glob_fn: Callable[[str], re.Pattern[str]],
) -> bool:
    """Match one normalized POSIX glob using exact traps_engine basename/depth rules."""
    rel_str, parts_len, name, is_unanchored = rel_ctx
    if norm_pat == "AGENTS.md":
        return name == "AGENTS.md"
    if norm_pat == "CONTEXT.md":
        return name == "CONTEXT.md" and parts_len == 1 and not is_unanchored
    if norm_pat == "*/CONTEXT.md":
        return name == "CONTEXT.md" and parts_len == 2 and not is_unanchored
    if rx.match(rel_str) is not None:
        return True
    if is_unanchored and not norm_pat.startswith("/"):
        stripped = rel_str.lstrip("/")
        cand_pat = norm_pat if norm_pat.startswith("**/") else f"**/{norm_pat}"
        return compile_glob_fn(cand_pat).match(stripped) is not None
    return False


def _has_sentinel(dir_path: Path, sentinel_files: frozenset[str]) -> bool:
    for s in sentinel_files:
        try:
            if (dir_path / s).exists():
                return True
        except OSError:
            continue
    return False


def _ancestor_has_sentinel(
    start_dir: Path,
    stop_root: Optional[Path],
    sentinel_files: frozenset[str],
) -> bool:
    if not sentinel_files:
        return False
    if stop_root is None:
        return _has_sentinel(start_dir, sentinel_files)
    cur = start_dir
    while True:
        if _has_sentinel(cur, sentinel_files):
            return True
        if cur == stop_root or cur.parent == cur:
            return False
        cur = cur.parent


def _matches_rel_prefix(rel_str: str, norm_prefixes: Tuple[str, ...], *, is_dir: bool) -> bool:
    if not norm_prefixes or not rel_str or rel_str == ".":
        return False
    check = rel_str if is_dir else (rel_str.rsplit("/", 1)[0] if "/" in rel_str else "")
    if not check:
        return False
    return any(check == p or check.startswith(p + "/") for p in norm_prefixes)


def _compute_rel(
    abs_path: Path,
    anchor_root: Optional[Path],
) -> Tuple[str, bool]:
    """Return (rel_posix, is_unanchored_abs) matching traps_engine.is_target_applicable."""
    if anchor_root is not None:
        try:
            return abs_path.relative_to(anchor_root).as_posix(), False
        except ValueError:
            return abs_path.as_posix(), True
    try:
        cwd_res = Path.cwd().resolve()
        return abs_path.relative_to(cwd_res).as_posix(), False
    except (OSError, ValueError):
        return abs_path.as_posix(), True


def _walk_dir_scandir(
    dir_path: str,
    ctx: Dict[str, Any],
    out: List[Tuple[Path, str, int, int, bool]],
) -> None:
    """Iteratively collect scannable files using os.scandir with link/sentinel pruning and depth cap."""
    sentinels: frozenset[str] = ctx["sentinels"]
    stack: List[Tuple[str, int]] = [(dir_path, 0)]
    while stack:
        cur_dir, depth = stack.pop()
        if depth > _MAX_WALK_DEPTH:
            continue
        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        if sentinels and any(e.name in sentinels for e in entries):
            continue
        subdirs: List[Tuple[str, int]] = []
        for entry in entries:
            if _should_skip_entry(entry):
                continue
            if _entry_is_dir(entry):
                if depth < _MAX_WALK_DEPTH and _dir_allowed(entry, ctx):
                    subdirs.append((entry.path, depth + 1))
            else:
                item = _collect_file_entry(entry, ctx)
                if item is not None:
                    out.append(item)
        stack.extend(reversed(subdirs))


def _should_skip_entry(entry: os.DirEntry[str]) -> bool:
    try:
        return entry.is_symlink()
    except OSError:
        return True


def _entry_is_dir(entry: os.DirEntry[str]) -> bool:
    try:
        return entry.is_dir(follow_symlinks=False)
    except OSError:
        return False


def _dir_allowed(entry: os.DirEntry[str], ctx: Dict[str, Any]) -> bool:
    if entry.name.lower() in ctx["pruned_lower"]:
        return False
    p = Path(entry.path)
    if _is_link(p):
        return False
    norm_prefixes = ctx["norm_prefixes"]
    if norm_prefixes:
        abs_p = os.path.abspath(entry.path).replace("\\", "/")
        root_pref = ctx.get("abs_root_prefix")
        if root_pref and abs_p.startswith(root_pref):
            rel = abs_p[len(root_pref):]
            if _matches_rel_prefix(rel, norm_prefixes, is_dir=True):
                return False
        else:
            for root in ctx["prefix_roots"]:
                try:
                    rel = p.resolve().relative_to(root).as_posix()
                except (OSError, ValueError):
                    continue
                if _matches_rel_prefix(rel, norm_prefixes, is_dir=True):
                    return False
    return True


def _collect_file_entry(
    entry: os.DirEntry[str],
    ctx: Dict[str, Any],
) -> Optional[Tuple[Path, str, int, int, bool]]:
    name = entry.name
    if name in ctx["excluded_names"]:
        return None
    exts: Optional[frozenset[str]] = ctx["exts"]
    if exts is not None and os.path.splitext(name)[1].lower() not in exts:
        return None
    try:
        st = os.lstat(entry.path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_reparse_tag", 0) in _LINK_REPARSE_TAGS):
        return None
    if st.st_size > ctx["max_size"]:
        return None
    return _finalize_file_tuple(Path(entry.path), st, ctx)


def _finalize_file_tuple(
    f_path: Path,
    st: os.stat_result,
    ctx: Dict[str, Any],
) -> Optional[Tuple[Path, str, int, int, bool]]:
    abs_norm = os.path.abspath(str(f_path)).replace("\\", "/")
    root_pref = ctx.get("abs_root_prefix")
    if root_pref and abs_norm.startswith(root_pref):
        rel_str = abs_norm[len(root_pref):]
        is_unanchored = False
        if ctx["excluded_resolved"] and (f_path in ctx["excluded_resolved"] or Path(abs_norm) in ctx["excluded_resolved"]):
            return None
    else:
        try:
            resolved = f_path.resolve()
        except OSError:
            resolved = f_path
        if ctx["excluded_resolved"] and (resolved in ctx["excluded_resolved"] or f_path in ctx["excluded_resolved"]):
            return None
        rel_str, is_unanchored = _compute_rel(resolved, ctx["anchor_root"])
    if not is_unanchored and ctx["norm_prefixes"]:
        if _matches_rel_prefix(rel_str, ctx["norm_prefixes"], is_dir=False):
            return None
    return (f_path, rel_str, st.st_mtime_ns, st.st_size, is_unanchored)


def _collect_single_file(
    p_target: Path,
    ctx: Dict[str, Any],
) -> Optional[Tuple[Path, str, int, int, bool]]:
    if p_target.name in ctx["excluded_names"] or _is_link(p_target):
        return None
    exts: Optional[frozenset[str]] = ctx["exts"]
    if exts is not None and p_target.suffix.lower() not in exts:
        return None
    try:
        st = p_target.stat()
    except OSError:
        return None
    if st.st_size > ctx["max_size"]:
        return None
    try:
        resolved = p_target.resolve()
    except OSError:
        resolved = p_target
    if _ancestor_has_sentinel(resolved.parent, ctx["anchor_root"], ctx["sentinels"]):
        return None
    rel_str, is_unanchored = _compute_rel(resolved, ctx["anchor_root"])
    parent_parts = PurePosixPath(rel_str).parts[:-1]
    if any(part.lower() in ctx["pruned_lower"] for part in parent_parts):
        return None
    if not is_unanchored and ctx["norm_prefixes"] and _matches_rel_prefix(rel_str, ctx["norm_prefixes"], is_dir=False):
        return None
    return _finalize_file_tuple(p_target, st, ctx)


def fast_walk_targets(
    targets: Sequence[Path | str],
    repo_root: Optional[Path],
    opts: Mapping[str, Any],
) -> List[Tuple[Path, str, int, int, bool]]:
    """Collect scannable files across paths with pruning, sentinel checks, and stat metadata."""
    anchor_root = Path(repo_root).resolve() if repo_root is not None else None
    prefix_roots = [anchor_root] if anchor_root is not None else []
    ctx = _build_walk_ctx(anchor_root, prefix_roots, opts)
    collected: List[Tuple[Path, str, int, int, bool]] = []
    for raw in targets:
        p_t = Path(raw)
        if not p_t.exists() or _is_link(p_t):
            continue
        if p_t.is_file():
            item = _collect_single_file(p_t, ctx)
            if item is not None:
                collected.append(item)
        elif p_t.is_dir():
            _walk_root_dir(p_t, ctx, collected)
    return collected


def _walk_root_dir(
    p_dir: Path,
    ctx: Dict[str, Any],
    collected: List[Tuple[Path, str, int, int, bool]],
) -> None:
    try:
        res_dir = p_dir.resolve()
    except OSError:
        res_dir = p_dir
    if res_dir not in ctx["prefix_roots"]:
        ctx["prefix_roots"].append(res_dir)
    if p_dir.name.lower() in ctx["pruned_lower"]:
        return
    if _ancestor_has_sentinel(res_dir, ctx["anchor_root"], ctx["sentinels"]):
        return
    if _matches_rel_prefix(_compute_rel(res_dir, ctx["anchor_root"])[0], ctx["norm_prefixes"], is_dir=True):
        return
    _walk_dir_scandir(str(p_dir), ctx, collected)


def _build_walk_ctx(
    anchor_root: Optional[Path],
    prefix_roots: List[Path],
    opts: Mapping[str, Any],
) -> Dict[str, Any]:
    abs_root_prefix = (str(anchor_root).replace("\\", "/").rstrip("/") + "/") if anchor_root is not None else None
    return {
        "anchor_root": anchor_root,
        "abs_root_prefix": abs_root_prefix,
        "prefix_roots": prefix_roots,
        "pruned_lower": opts["pruned_lower"],
        "norm_prefixes": opts["norm_prefixes"],
        "sentinels": opts["sentinels"],
        "excluded_names": opts["excluded_names"],
        "exts": opts["exts"],
        "max_size": opts["max_size"],
        "excluded_resolved": opts["excluded_resolved"],
    }


def _scan_multiline(
    pt: Mapping[str, Any],
    scan_content: str,
    orig_content: str,
    file_path: str,
    max_hits: int = MAX_VIOLATIONS_PER_FILE,
) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    line_no = 1
    last_pos = 0
    for match in pt["compiled"].finditer(scan_content):
        if len(hits) >= max_hits:
            break
        start = match.start()
        line_no += scan_content.count("\n", last_pos, start)
        last_pos = start
        snippet = re.sub(r"\s+", " ", orig_content[start:match.end()]).strip()[:100]
        hits.append(_make_violation(pt, file_path, line_no, snippet))
    return hits


def _scan_lines(
    pt: Mapping[str, Any],
    scan_lines: Sequence[str],
    orig_lines: Sequence[str],
    file_path: str,
    max_hits: int = MAX_VIOLATIONS_PER_FILE,
) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    compiled = pt["compiled"]
    for line_no, line in enumerate(scan_lines, 1):
        if len(hits) >= max_hits:
            break
        if compiled.search(line):
            orig = orig_lines[line_no - 1] if 0 <= line_no - 1 < len(orig_lines) else line
            hits.append(_make_violation(pt, file_path, line_no, orig.strip()[:100]))
    return hits


def _make_violation(pt: Mapping[str, Any], file_path: str, line_no: int, snippet: str) -> Dict[str, Any]:
    return {
        "trap_id": pt["trap_id"],
        "title": pt["title"],
        "domain": pt["domain"],
        "forbidden": pt["forbidden"],
        "remediation": pt["remediation"],
        "file": file_path,
        "line": line_no,
        "snippet": snippet,
    }


def _trap_applies(
    pt: Mapping[str, Any],
    rel_ctx: Tuple[str, int, str, bool],
    compile_glob_fn: Callable[[str], re.Pattern[str]],
) -> bool:
    exc = pt["exc_globs"]
    if exc and any(_glob_match_one(rel_ctx, np, rx, compile_glob_fn) for np, rx in exc):
        return False
    inc = pt["inc_globs"]
    if inc and not any(_glob_match_one(rel_ctx, np, rx, compile_glob_fn) for np, rx in inc):
        return False
    return True


def audit_file_prepared(
    f_path: Path,
    rel_ctx: Tuple[str, bool],
    prepared_traps: Sequence[Mapping[str, Any]],
    hooks: Mapping[str, Any],
    content: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Audit one file against precompiled traps using whole-file MULTILINE prechecks."""
    if content is None:
        try:
            content = f_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
    rel_str, is_unanchored = rel_ctx
    glob_ctx = (rel_str, len(PurePosixPath(rel_str).parts), f_path.name, is_unanchored)
    is_rs = f_path.suffix.lower() == ".rs"
    state: Dict[str, Any] = {"lines": None, "masked": None, "masked_lines": None}
    violations: List[Dict[str, Any]] = []
    for pt in prepared_traps:
        remaining = MAX_VIOLATIONS_PER_FILE - len(violations)
        if remaining <= 0:
            break
        if not _trap_applies(pt, glob_ctx, hooks["compile_glob"]):
            continue
        scan_content = _select_scan_content(pt, content, is_rs, state, hooks["mask_rust"])
        if pt["match_mode"] == "multiline":
            violations.extend(_scan_multiline(pt, scan_content, content, str(f_path), max_hits=remaining))
            continue
        pre = pt["compiled_ml"]
        if pre is not None and pre.search(scan_content) is None:
            continue
        orig_lines, scan_lines = _select_scan_lines(pt, content, scan_content, is_rs, state)
        violations.extend(_scan_lines(pt, scan_lines, orig_lines, str(f_path), max_hits=remaining))
    return violations


def _select_scan_content(
    pt: Mapping[str, Any],
    content: str,
    is_rs: bool,
    state: Dict[str, Any],
    mask_rust_fn: Callable[[str], str],
) -> str:
    if is_rs and pt["negates_tests"]:
        if state["masked"] is None:
            state["masked"] = mask_rust_fn(content)
        return state["masked"]
    return content


def _select_scan_lines(
    pt: Mapping[str, Any],
    content: str,
    scan_content: str,
    is_rs: bool,
    state: Dict[str, Any],
) -> Tuple[List[str], List[str]]:
    if state["lines"] is None:
        state["lines"] = content.splitlines()
    orig_lines = state["lines"]
    if is_rs and pt["negates_tests"]:
        if state["masked_lines"] is None:
            state["masked_lines"] = orig_lines if scan_content == content else scan_content.splitlines()
        return orig_lines, state["masked_lines"]
    return orig_lines, orig_lines


def _cache_entry_valid(cached: Any, mtime_ns: int, size: int) -> bool:
    if not isinstance(cached, dict):
        return False
    c_mtime = cached.get("mtime_ns")
    c_size = cached.get("size")
    viols = cached.get("violations")
    if type(c_mtime) is not int or type(c_size) is not int:
        return False
    if c_mtime != mtime_ns or c_size != size or not isinstance(viols, list):
        return False
    return all(
        isinstance(v, dict)
        and isinstance(v.get("trap_id"), str)
        and isinstance(v.get("file"), str)
        and type(v.get("line")) is int
        for v in viols
    )


def _rewrite_violation_paths(cached_viols: Sequence[Mapping[str, Any]], f_path: Path) -> List[Dict[str, Any]]:
    target_str = str(f_path)
    out: List[Dict[str, Any]] = []
    for item in cached_viols:
        copy_item = dict(item)
        copy_item["file"] = target_str
        out.append(copy_item)
    return out


def fast_scan_paths(
    targets: Sequence[Path | str],
    traps: Sequence[Mapping[str, Any]],
    repo_root: Optional[Path],
    hooks: Mapping[str, Any],
    walk_opts: Mapping[str, Any],
    cache_opts: Optional[Mapping[str, Any]] = None,
) -> Tuple[int, List[Dict[str, Any]]]:
    """Walk, prefilter, and scan paths with optional fail-closed mtime/size/SHA cache."""
    files = fast_walk_targets(targets, repo_root, walk_opts)
    cache_path = cache_opts.get("cache_path") if cache_opts else None
    cached_files = (
        load_scan_cache(
            Path(cache_path),
            str(cache_opts.get("registry_sha", "")),
            str(cache_opts.get("packs_key", "")),
            str(cache_opts.get("config_sha", "")),
        )
        if cache_path is not None
        else {}
    )
    prepared: Optional[List[Dict[str, Any]]] = None
    new_entries: Dict[str, Any] = {}
    all_violations: List[Dict[str, Any]] = []
    dirty = False
    for f_path, rel_str, mtime_ns, size, is_unanchored in files:
        key = f"{rel_str}|{int(is_unanchored)}"
        cached = cached_files.get(key)
        if cache_path is not None and _cache_entry_valid(cached, mtime_ns, size):
            viols = _rewrite_violation_paths(cached["violations"], f_path)
        else:
            if prepared is None:
                prepared = prepare_traps(traps, hooks)
            viols = audit_file_prepared(f_path, (rel_str, is_unanchored), prepared, hooks)
            dirty = True
        if cache_path is not None:
            new_entries[key] = {"mtime_ns": mtime_ns, "size": size, "violations": viols}
        all_violations.extend(viols)
    if cache_path is not None and (dirty or len(new_entries) != len(cached_files)):
        _persist_cache_safe(Path(cache_path), cache_opts or {}, new_entries)
    return len(files), all_violations


def _persist_cache_safe(
    cache_path: Path,
    cache_opts: Mapping[str, Any],
    entries: Mapping[str, Any],
) -> None:
    meta = {
        "registry_sha": str(cache_opts.get("registry_sha", "")),
        "packs_key": str(cache_opts.get("packs_key", "")),
        "config_sha": str(cache_opts.get("config_sha", "")),
    }
    try:
        save_scan_cache(cache_path, meta, entries)
    except OSError:
        pass
