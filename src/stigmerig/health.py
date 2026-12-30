"""Core-4 polyglot ISO 25010 and SIG code health, Type-2 clone, and CLI engine."""

from __future__ import annotations

import argparse
import ast
import bisect
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Iterator, Optional, Sequence

from stigmerig.topology import (
    _find_matching_brace,
    _is_pruned,
    _mask_rust_cfg_test,
    build_polyglot_topology,
    compute_topology_metrics,
)
from stigmerig.traps import DEFAULT_PRUNED_DIRS


CODE_HEALTH_EXTENSIONS: frozenset[str] = frozenset({
    ".py", ".pyi", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".rs", ".go",
})
_JS_EXTENSIONS = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})
_CONTROL_KW = frozenset({"if", "for", "while", "switch", "catch", "else", "return", "match"})
_CLONE_KEYWORDS = frozenset({
    "and", "as", "async", "await", "break", "case", "catch", "class", "const",
    "continue", "def", "default", "defer", "elif", "else", "enum", "except",
    "export", "false", "finally", "fn", "for", "from", "func", "function",
    "go", "if", "impl", "import", "in", "interface", "is", "lambda", "let",
    "loop", "match", "mut", "nil", "none", "not", "null", "or", "pass", "pub",
    "raise", "range", "return", "select", "self", "struct", "switch", "throw",
    "true", "try", "type", "typeof", "undefined", "unsafe", "use", "var",
    "while", "with", "yield",
})
_PY_BRANCH_NODES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)
_TEST_FILE_RE = re.compile(r"(?:^test_.*\.py$|.*_test\.(?:py|go)$|.*\.(?:test|spec)\.[^.]+$)", re.I)
_CLONE_TOKEN_RE = re.compile(r"[A-Za-z_]\w*|\d+(?:\.\d+)?|=>|&&|\|\||[=!<>]=|[{}()\[\].,:;+\-*/%<>!&|^~?]")
_TS_FN_RE = re.compile(
    r"(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)[^{;]*\{"
)
_TS_ARROW_RE = re.compile(
    r"(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?\(([^)]*)\)\s*(?::[^=>]+)?=>\s*\{"
)
_TS_METHOD_RE = re.compile(
    r"^[ \t]*(?:(?:public|private|protected|static|async|readonly)\s+)*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)\s*(?::[^{;\n]+)?\{",
    re.M,
)
_RUST_FN_RE = re.compile(
    r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)[^{;]*\{"
)
_GO_FN_RE = re.compile(r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?\(([^)]*)\)[^{]*\{")


def is_test_source_path(rel_path: str | Path) -> bool:
    """Return True if rel_path belongs to a test directory or test file name."""
    norm = str(rel_path).replace("\\", "/")
    parts = [p.lower() for p in norm.split("/") if p]
    if any(p in {"tests", "test", "__tests__"} for p in parts[:-1]):
        return True
    name = parts[-1] if parts else ""
    return bool(_TEST_FILE_RE.match(name))


def _py_param_count(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """Count named parameters excluding self and cls."""
    all_args = list(fn.args.posonlyargs) + list(fn.args.args) + list(fn.args.kwonlyargs)
    return sum(1 for a in all_args if a.arg not in {"self", "cls"})


def _py_walk_local(node: ast.AST, acc: list[ast.AST]) -> None:
    """Collect AST nodes inside a Python unit without descending into nested defs."""
    acc.append(node)
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        _py_walk_local(child, acc)


def _py_is_docstring(stmt: ast.stmt) -> bool:
    """Return True if stmt is a plain string-literal expression."""
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str)


def _py_clone_hash(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """Compute identifier-normalized SHA-256 hash of a Python function body."""
    body = [s for idx, s in enumerate(fn.body) if not (idx == 0 and _py_is_docstring(s))]
    tokens: list[str] = []
    id_map: dict[str, str] = {}
    for stmt in body:
        _py_serialize_ast(stmt, tokens, id_map)
    return hashlib.sha256("|".join(tokens).encode("utf-8")).hexdigest()


def _py_serialize_ast(node: ast.AST, tokens: list[str], id_map: dict[str, str]) -> None:
    """Serialize AST structure with positional identifier normalization (_idN)."""
    tokens.append(type(node).__name__)
    if isinstance(node, ast.Name):
        sym = id_map.setdefault(node.id, f"_id{len(id_map)}")
        tokens.append(sym)
    elif isinstance(node, ast.arg):
        sym = id_map.setdefault(node.arg, f"_id{len(id_map)}")
        tokens.append(sym)
    elif isinstance(node, ast.Attribute):
        tokens.append(node.attr)
    elif isinstance(node, ast.Constant):
        tokens.append(f"C:{type(node.value).__name__}:{repr(node.value)}")
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.expr_context):
            continue
        _py_serialize_ast(child, tokens, id_map)


def _measure_python_unit(fn: ast.FunctionDef | ast.AsyncFunctionDef, qual_name: str) -> dict[str, Any]:
    """Compute LOC, CC, parameter count, statements, and clone hash for Python unit."""
    local_nodes: list[ast.AST] = []
    for idx, stmt in enumerate(fn.body):
        if idx == 0 and _py_is_docstring(stmt):
            continue
        _py_walk_local(stmt, local_nodes)
    cc = 1
    body_stmts = 0
    for nd in local_nodes:
        if isinstance(nd, ast.stmt):
            body_stmts += 1
        if isinstance(nd, _PY_BRANCH_NODES):
            cc += 1
        elif type(nd).__name__ == "MatchCase":
            cc += 1
        elif isinstance(nd, ast.comprehension):
            cc += len(nd.ifs)
        elif isinstance(nd, ast.BoolOp):
            cc += max(0, len(nd.values) - 1)
    end_ln = getattr(fn, "end_lineno", None) or fn.lineno
    return {
        "name": qual_name,
        "kind": "method" if "." in qual_name else "function",
        "line_number": fn.lineno,
        "loc": max(1, end_ln - fn.lineno + 1),
        "cc": cc,
        "params": _py_param_count(fn),
        "body_stmts": body_stmts,
        "clone_hash": _py_clone_hash(fn),
    }


def _collect_py_units(stmts: list[ast.stmt], prefix: str, out: list[dict[str, Any]]) -> None:
    """Recursively collect Python function and class-method metrics."""
    for node in stmts:
        if isinstance(node, ast.ClassDef):
            cls_prefix = f"{prefix}.{node.name}" if prefix else node.name
            _collect_py_units(node.body, cls_prefix, out)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            qname = f"{prefix}.{node.name}" if prefix else node.name
            out.append(_measure_python_unit(node, qname))


def _mask_comments_and_strings(text: str) -> str:
    """Replace comment bodies and string contents with spaces, preserving lines/quotes."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i)
            i = n if end == -1 else end
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            chunk = text[i:] if end == -1 else text[i:end + 2]
            out.append("\n" * chunk.count("\n"))
            i = n if end == -1 else end + 2
        elif ch in ('"', "'", "`"):
            i = _mask_quoted(text, i, out)
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _mask_quoted(text: str, start: int, out: list[str]) -> int:
    """Emit empty quotes matching newlines for a string literal."""
    quote = text[start]
    out.append(quote)
    i, n = start + 1, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and quote != "`" and i + 1 < n:
            i += 2
            continue
        if ch == "\n":
            out.append("\n")
        elif ch == quote:
            out.append(quote)
            return i + 1
        i += 1
    out.append(quote)
    return n


def _count_brace_params(raw_params: str, lang: str) -> int:
    """Count top-level comma-separated params outside nested brackets."""
    cleaned = raw_params.strip()
    if not cleaned:
        return 0
    parts = _split_top_commas(cleaned)
    count = 0
    for part in parts:
        token = part.strip()
        if not token:
            continue
        if lang == "rust" and re.match(r"^(?:&\s*(?:mut\s+)?)?(?:mut\s+)?self\b", token):
            continue
        count += 1
    return count


def _split_top_commas(text: str) -> list[str]:
    """Split text on commas at zero bracket/angle/paren depth."""
    parts: list[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(text):
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(text[start:idx])
            start = idx + 1
    parts.append(text[start:])
    return parts


def _brace_body_cc(body: str, lang: str) -> int:
    """Estimate cyclomatic complexity for TS/JS, Rust, or Go function body."""
    cc = 1
    cc += len(re.findall(r"\b(?:if|for|while|loop|case|catch)\b", body))
    cc += len(re.findall(r"&&|\|\|", body))
    cc += len(re.findall(r"\?(?![.?])", body))
    if lang == "rust":
        cc += len(re.findall(r"=>", body))
    return cc


def _brace_body_stmts(body: str) -> int:
    """Count logical non-empty statements in a brace-delimited body."""
    inner = body.strip()
    if inner.startswith("{") and inner.endswith("}"):
        inner = inner[1:-1]
    expanded = inner.replace("{", "\n").replace("}", "\n").replace(";", "\n")
    lines = [ln.strip() for ln in expanded.splitlines()]
    return sum(1 for ln in lines if ln and ln not in {"else", "{", "}"})


def _brace_clone_hash(body: str) -> str:
    """Compute Type-2 identifier-normalized SHA-256 hash over brace body."""
    id_map: dict[str, str] = {}
    norm_tokens: list[str] = []
    for tok in _CLONE_TOKEN_RE.findall(body):
        if tok[0].isalpha() or tok[0] == "_":
            if tok in _CLONE_KEYWORDS:
                norm_tokens.append(tok)
            else:
                norm_tokens.append(id_map.setdefault(tok, f"_id{len(id_map)}"))
        else:
            norm_tokens.append(tok)
    return hashlib.sha256("|".join(norm_tokens).encode("utf-8")).hexdigest()


def _find_brace_headers(clean: str, lang: str) -> list[tuple[int, str, str, int]]:
    """Locate (start_offset, name, raw_params, open_brace_offset) spans."""
    patterns = (
        (_RUST_FN_RE,) if lang == "rust" else
        (_GO_FN_RE,) if lang == "go" else
        (_TS_FN_RE, _TS_ARROW_RE, _TS_METHOD_RE)
    )
    seen_braces: set[int] = set()
    found: list[tuple[int, str, str, int]] = []
    for pat in patterns:
        for m in pat.finditer(clean):
            name = m.group(1)
            brace_idx = m.end() - 1
            if name in _CONTROL_KW or brace_idx in seen_braces:
                continue
            seen_braces.add(brace_idx)
            found.append((m.start(), name, m.group(2), brace_idx))
    found.sort(key=lambda item: item[0])
    return found


def _newline_offsets(text: str) -> list[int]:
    """Return sorted character offsets of newline characters in text."""
    offsets: list[int] = []
    pos = text.find("\n")
    while pos != -1:
        offsets.append(pos)
        pos = text.find("\n", pos + 1)
    return offsets


def _measure_brace_units(content: str, lang: str) -> list[dict[str, Any]]:
    """Measure unit metrics for TS/JS, Rust, or Go source text."""
    masked = _mask_comments_and_strings(content)
    clean = _mask_rust_cfg_test(masked) if lang == "rust" else masked
    nl_offsets = _newline_offsets(clean)
    headers = _find_brace_headers(clean, lang)
    units: list[dict[str, Any]] = []
    for start_idx, name, raw_params, brace_idx in headers:
        end_idx = _find_matching_brace(clean, brace_idx)
        body = clean[brace_idx:end_idx]
        start_line = bisect.bisect_left(nl_offsets, start_idx) + 1
        end_line = bisect.bisect_left(nl_offsets, end_idx) + 1
        units.append({
            "name": name,
            "kind": "function",
            "line_number": start_line,
            "loc": max(1, end_line - start_line + 1),
            "cc": _brace_body_cc(body, lang),
            "params": _count_brace_params(raw_params, lang),
            "body_stmts": _brace_body_stmts(body),
            "clone_hash": _brace_clone_hash(body),
        })
    return units


def measure_units(path: str | Path, content: str | None = None) -> list[dict[str, Any]]:
    """Measure complexity, LOC, parameters, and Type-2 clone hash per unit."""
    file_path = Path(path)
    suf = file_path.suffix.lower()
    if suf not in CODE_HEALTH_EXTENSIONS:
        return []
    text = content if content is not None else file_path.read_text(encoding="utf-8", errors="replace")
    if suf in {".py", ".pyi"}:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return []
        units: list[dict[str, Any]] = []
        _collect_py_units(tree.body, "", units)
        return units
    lang = "rust" if suf == ".rs" else ("go" if suf == ".go" else "ts")
    return _measure_brace_units(text, lang)


def find_cross_module_clones(
    paths: Sequence[str | Path],
    min_statements: int = 12,
    include_intra_file: bool = False,
) -> list[dict[str, Any]]:
    """Detect Type-2 near-clones across scanned source files."""
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for raw_path in paths:
        rel_str = str(raw_path).replace("\\", "/")
        if is_test_source_path(rel_str):
            continue
        p = Path(raw_path)
        if not p.is_file() or p.suffix.lower() not in CODE_HEALTH_EXTENSIONS:
            continue
        for unit in measure_units(p):
            if unit["body_stmts"] >= min_statements:
                buckets[unit["clone_hash"]].append({
                    "path": rel_str,
                    "unit": unit["name"],
                    "line_number": unit["line_number"],
                    "body_stmts": unit["body_stmts"],
                })
    groups: list[dict[str, Any]] = []
    for chash, occs in sorted(buckets.items()):
        distinct_files = {o["path"] for o in occs}
        min_match = len(occs) >= 2 if include_intra_file else len(distinct_files) >= 2
        if min_match:
            groups.append({"clone_hash": chash, "statement_count": max(o["body_stmts"] for o in occs), "occurrences": occs})
    return groups


def _run_git(repo_root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    """Execute git subcommand safely in repo_root with UTF-8 decoding."""
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _filter_changed_paths(
    repo_root: Path,
    base_ref: str,
    target_ref: str | None,
    paths: Sequence[str] | None,
    opts: dict[str, Any],
) -> list[str]:
    """Enumerate changed and untracked Core-4 code files within filter policy."""
    diff_args = ["diff", "--name-only", base_ref] if target_ref is None else ["diff", "--name-only", base_ref, target_ref]
    res = _run_git(repo_root, diff_args)
    raw = [line.strip().replace("\\", "/") for line in res.stdout.splitlines() if line.strip()]
    if target_ref is None:
        untracked = _run_git(repo_root, ["ls-files", "--others", "--exclude-standard"])
        raw.extend(line.strip().replace("\\", "/") for line in untracked.stdout.splitlines() if line.strip())
    allow = {str(p).replace("\\", "/").lstrip("./") for p in paths} if paths is not None else None
    pruned_parts, pruned_prefs, sentinels = _build_filter_sets(opts)
    selected: list[str] = []
    for rel in sorted(set(raw)):
        if allow is not None and rel not in allow:
            continue
        if Path(rel).suffix.lower() not in CODE_HEALTH_EXTENSIONS:
            continue
        if _path_blocked(repo_root, rel, pruned_parts, pruned_prefs, sentinels):
            continue
        selected.append(rel)
    return selected


def _build_filter_sets(opts: dict[str, Any]) -> tuple[set[str], tuple[str, ...], set[str]]:
    """Build normalized directory prune sets and sentinel filename set."""
    parts = {p.lower() for p in DEFAULT_PRUNED_DIRS}
    prefs: list[str] = []
    for raw in opts.get("extra_pruned_dirs", ()):
        norm = str(raw).replace("\\", "/").strip("/").lower()
        if "/" in norm:
            prefs.append(norm)
        elif norm:
            parts.add(norm)
    sentinels = {str(s) for s in opts.get("sentinel_files", ()) if s}
    return parts, tuple(prefs), sentinels


def _path_blocked(
    repo_root: Path, rel: str, pruned_parts: set[str], pruned_prefs: tuple[str, ...], sentinels: set[str]
) -> bool:
    """Return True if rel hits pruned dir rules or any parent sentinel file."""
    if _is_pruned(rel, pruned_parts, pruned_prefs):
        return True
    if not sentinels:
        return False
    curr = (repo_root / rel).parent
    while curr >= repo_root:
        if any((curr / s).is_file() for s in sentinels):
            return True
        if curr == repo_root:
            break
        curr = curr.parent
    return False


def _read_git_content(repo_root: Path, ref: str | None, rel_path: str) -> str | None:
    """Read file content from working tree (ref is None) or git object."""
    if ref is None:
        fpath = repo_root / rel_path
        return fpath.read_text(encoding="utf-8", errors="replace") if fpath.is_file() else None
    res = _run_git(repo_root, ["show", f"{ref}:{rel_path}"])
    return res.stdout if res.returncode == 0 else None


def _filter_subdirs(
    rel_dir: str, dirnames: list[str], pruned_parts: set[str], pruned_prefs: tuple[str, ...]
) -> list[str]:
    """Return sorted child directory names excluding pruned paths."""
    prefix = f"{rel_dir}/" if rel_dir else ""
    return sorted(
        d for d in dirnames if d.lower() not in pruned_parts and not _is_pruned(f"{prefix}{d}", pruned_parts, pruned_prefs)
    )


def _iter_unpruned_source_files(
    repo_root: Path, base: Path, opts: dict[str, Any]
) -> Iterator[tuple[Path, str]]:
    """Yield (path, repo_rel) Core-4 source files while pruning blocked dirs top-down."""
    if not base.is_dir():
        return
    pruned_parts, pruned_prefs, sentinels = _build_filter_sets(opts)
    if base != repo_root and _path_blocked(
        repo_root, base.relative_to(repo_root).as_posix(), pruned_parts, pruned_prefs, sentinels
    ):
        return
    for dirpath, dirnames, filenames in os.walk(base):
        curr = Path(dirpath)
        rel_dir = "" if curr == repo_root else curr.relative_to(repo_root).as_posix()
        if sentinels and any(s in filenames for s in sentinels):
            dirnames[:] = []
            continue
        dirnames[:] = _filter_subdirs(rel_dir, dirnames, pruned_parts, pruned_prefs)
        prefix = f"{rel_dir}/" if rel_dir else ""
        for fname in sorted(filenames):
            if Path(fname).suffix.lower() in CODE_HEALTH_EXTENSIONS:
                yield curr / fname, f"{prefix}{fname}"


def _collect_sibling_clone_hashes(
    repo_root: Path, changed_rels: list[str], opts: dict[str, Any]
) -> dict[str, set[str]]:
    """Index existing unit clone hashes in sibling non-test directories."""
    top_dirs = {rel.split("/", 1)[0] if "/" in rel else "." for rel in changed_rels if not is_test_source_path(rel)}
    min_stmts = int(opts.get("min_clone_stmts", 12))
    hash_files: dict[str, set[str]] = defaultdict(set)
    for top in top_dirs:
        base = repo_root if top == "." else repo_root / top
        for f, rel in _iter_unpruned_source_files(repo_root, base, opts):
            if is_test_source_path(rel):
                continue
            for u in measure_units(f):
                if u["body_stmts"] >= min_stmts:
                    hash_files[u["clone_hash"]].add(rel)
    return hash_files


def _evaluate_unit_ratchet(
    rel: str, curr_unit: dict[str, Any], base_unit: dict[str, Any] | None, limits: dict[str, int]
) -> list[dict[str, Any]]:
    """Check LOC, CC, and param monotonic ratchet rules for one unit."""
    breaches: list[dict[str, Any]] = []
    for metric, key in (("loc", "max_loc"), ("cc", "max_cc"), ("params", "max_params")):
        limit = limits[key]
        after = int(curr_unit[metric])
        before = int(base_unit[metric]) if base_unit is not None else None
        ceiling = limit if before is None else max(limit, before)
        if after > ceiling:
            breaches.append({
                "path": rel,
                "unit": curr_unit["name"],
                "metric": metric,
                "before": before,
                "after": after,
                "limit": limit,
            })
    return breaches


def _audit_single_file(
    repo_root: Path, rel: str, refs: tuple[str, str | None], limits: dict[str, int], sibling_hashes: dict[str, set[str]]
) -> tuple[list[dict[str, Any]], int, int, int]:
    """Audit one changed file against monotonic unit and Type-2 clone ratchets."""
    base_ref, target_ref = refs
    curr_text = _read_git_content(repo_root, target_ref, rel)
    if curr_text is None:
        return [], 0, 0, 0
    curr_units = measure_units(rel, curr_text)
    base_text = _read_git_content(repo_root, base_ref, rel)
    base_units = measure_units(rel, base_text) if base_text is not None else []
    base_by_name = {u["name"]: u for u in base_units}
    base_hashes = {u["clone_hash"] for u in base_units}
    violations: list[dict[str, Any]] = []
    max_cc = 0
    clones_hit = 0
    is_test = is_test_source_path(rel)
    for unit in curr_units:
        max_cc = max(max_cc, int(unit["cc"]))
        violations.extend(_evaluate_unit_ratchet(rel, unit, base_by_name.get(unit["name"]), limits))
        if not is_test and unit["body_stmts"] >= limits["min_clone_stmts"]:
            peers = sibling_hashes.get(unit["clone_hash"], set()) - {rel}
            if peers and unit["clone_hash"] not in base_hashes:
                clones_hit += 1
                violations.append({
                    "path": rel,
                    "unit": unit["name"],
                    "metric": "clone",
                    "before": None,
                    "after": unit["body_stmts"],
                    "limit": limits["min_clone_stmts"] - 1,
                })
    return violations, len(curr_units), max_cc, clones_hit


def _resolve_git_root(path: Path) -> tuple[Path, Optional[str]]:
    """Resolve nearest ancestor containing .git and optional relative subdirectory prefix."""
    resolved = path.resolve()
    for cand in (resolved, *resolved.parents):
        if (cand / ".git").exists():
            if cand == resolved:
                return resolved, None
            return cand, resolved.relative_to(cand).as_posix()
    return resolved, None


def audit_git_diff(
    repo_root: str | Path,
    base_ref: str = "HEAD",
    target_ref: str | None = None,
    paths: Sequence[str] | None = None,
    **options: Any,
) -> dict[str, Any]:
    """Enforce monotonic unit health and Type-2 clone ratchets over git diffs."""
    root, sub_prefix = _resolve_git_root(Path(repo_root))
    limits = {
        "max_loc": int(options.get("max_loc", 60)),
        "max_cc": int(options.get("max_cc", 15)),
        "max_params": int(options.get("max_params", 6)),
        "min_clone_stmts": int(options.get("min_clone_stmts", 12)),
    }
    changed = _filter_changed_paths(root, base_ref, target_ref, paths, options)
    if sub_prefix is not None:
        changed = [r for r in changed if r == sub_prefix or r.startswith(f"{sub_prefix}/")]
    sibling_hashes = _collect_sibling_clone_hashes(root, changed, options) if changed else {}
    all_violations: list[dict[str, Any]] = []
    total_units, max_cc, clone_hits = 0, 0, 0
    for rel in changed:
        v, cnt, ucc, chits = _audit_single_file(root, rel, (base_ref, target_ref), limits, sibling_hashes)
        all_violations.extend(v)
        total_units += cnt
        max_cc = max(max_cc, ucc)
        clone_hits += chits
    return {
        "ok": len(all_violations) == 0,
        "violations": all_violations,
        "units_checked": total_units,
        "max_unit_cc": max_cc,
        "cross_module_clones": clone_hits,
    }


def compute_git_churn(repo_root: str | Path, days: int = 14, **options: Any) -> dict[str, Any]:
    """Summarize recent per-file git churn within the trailing day window."""
    root = Path(repo_root).resolve()
    parts, prefs, sentinels = _build_filter_sets(options)
    res = _run_git(root, ["log", f"--since={int(days)}.days", "--numstat", "--pretty=format:COMMIT:%H"])
    files: dict[str, dict[str, Any]] = {}
    commits = 0
    for line in res.stdout.splitlines():
        if line.startswith("COMMIT:"):
            commits += 1
            continue
        parts_row = line.split("\t")
        if len(parts_row) == 3 and parts_row[0].isdigit() and parts_row[1].isdigit():
            if _path_blocked(root, parts_row[2].replace("\\", "/"), parts, prefs, sentinels):
                continue
            rec = files.setdefault(parts_row[2], {"commits": 0, "added": 0, "deleted": 0})
            rec["commits"] += 1
            rec["added"] += int(parts_row[0])
            rec["deleted"] += int(parts_row[1])
    top = sorted(files.items(), key=lambda kv: (kv[1]["commits"], kv[1]["added"] + kv[1]["deleted"]), reverse=True)[:15]
    return {"days": int(days), "commits_scanned": commits, "top_churn_files": [{"path": p, **m} for p, m in top]}


def add_health_parser(subparsers: Any) -> argparse.ArgumentParser:
    """Register `stigmerig health` subcommands (diff, scan, topology)."""
    health_parser = subparsers.add_parser("health", help="Polyglot unit health, clone, and topology checks")
    health_sub = health_parser.add_subparsers(dest="health_command")
    _add_diff_subparser(health_sub)
    _add_scan_subparser(health_sub)
    _add_topology_subparser(health_sub)
    return health_parser


def _add_diff_subparser(sub: Any) -> None:
    """Add `health diff` subparser arguments."""
    p = sub.add_parser("diff", help="Audit monotonic code health over git diff")
    p.add_argument("--root", default=None, help="Git repository root (defaults to --rig-dir parent when explicit)")
    p.add_argument("--base", default="HEAD", help="Base git ref (default: HEAD)")
    p.add_argument("--target", default=None, help="Optional target git ref")
    p.add_argument("--max-loc", type=int, default=60)
    p.add_argument("--max-cc", type=int, default=15)
    p.add_argument("--max-params", type=int, default=6)
    p.add_argument("--min-clone-stmts", type=int, default=12)
    p.add_argument("--json", action="store_true")


def _add_scan_subparser(sub: Any) -> None:
    """Add `health scan` subparser arguments."""
    p = sub.add_parser("scan", help="Scan files or directory for code health ceilings and clones")
    p.add_argument("path", nargs="?", default=None, help="Optional positional file or directory to scan")
    p.add_argument("--root", default=None, help="File or directory to scan (defaults to --rig-dir parent when explicit)")
    p.add_argument("--max-loc", type=int, default=60)
    p.add_argument("--max-cc", type=int, default=15)
    p.add_argument("--max-params", type=int, default=6)
    p.add_argument("--min-clone-stmts", type=int, default=12)
    p.add_argument("--churn-days", type=int, default=0, help="Optional git churn summary window")
    p.add_argument("--json", action="store_true")


def _add_topology_subparser(sub: Any) -> None:
    """Add `health topology` subparser arguments."""
    p = sub.add_parser("topology", help="Analyze polyglot dependency cycles, fan-in, and Gini balance")
    p.add_argument("--root", default=None, help="Directory to analyze (defaults to --rig-dir parent when explicit)")
    p.add_argument("--fail-on-cycles", action="store_true")
    p.add_argument("--max-fan-in", type=int, default=None)
    p.add_argument("--include-lazy-imports", action="store_true")
    p.add_argument("--orphans", action="store_true", help="Report non-entrypoint zero-inbound modules")
    p.add_argument("--min-age-days", type=int, default=90, help="Age threshold in days for --fail-on-orphans")
    p.add_argument("--fail-on-orphans", action="store_true", help="Exit 1 when aged orphans meet --min-age-days")
    p.add_argument("--co-change", action="store_true", help="Report git temporal co-change coupling pairs")
    p.add_argument("--co-change-days", type=int, default=90, help="Git history window in days for --co-change")
    p.add_argument("--min-co-commits", type=int, default=3, help="Minimum shared commits for --co-change")
    p.add_argument("--min-coupling", type=float, default=0.5, help="Minimum Jaccard coupling ratio (0.0-1.0)")
    p.add_argument("--max-commit-files", type=int, default=20, help="Skip bulk commits touching more than N files")
    p.add_argument("--json", action="store_true")


def _validate_co_change_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Validate optional --co-change numeric bounds."""
    days = getattr(args, "co_change_days", None)
    if days is not None and (isinstance(days, bool) or days < 1):
        parser.error("--co-change-days must be an integer >= 1")
    min_co = getattr(args, "min_co_commits", None)
    if min_co is not None and (isinstance(min_co, bool) or min_co < 1):
        parser.error("--min-co-commits must be an integer >= 1")
    min_cpl = getattr(args, "min_coupling", None)
    if min_cpl is not None and (isinstance(min_cpl, bool) or not (0.0 <= float(min_cpl) <= 1.0)):
        parser.error("--min-coupling must be between 0.0 and 1.0")
    max_files = getattr(args, "max_commit_files", None)
    if max_files is not None and (isinstance(max_files, bool) or max_files < 1):
        parser.error("--max-commit-files must be an integer >= 1")


def validate_health_cli_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Validate `stigmerig health` arguments."""
    if not getattr(args, "health_command", None):
        parser.error("health requires a subcommand: diff, scan, or topology")
    min_age = getattr(args, "min_age_days", None)
    if min_age is not None and (isinstance(min_age, bool) or min_age < 0):
        parser.error("--min-age-days must be a non-negative integer")
    _validate_co_change_args(args, parser)


def _resolve_health_rig_dir(args: argparse.Namespace, root_path: Path) -> Path:
    """Resolve .stigmerig directory from CLI, env, or target root ancestry."""
    from stigmerig.traps import resolve_rig_dir

    explicit = getattr(args, "rig_dir", None) or os.environ.get("STIGMERIG_ROOT")
    if explicit:
        return resolve_rig_dir(explicit)
    start = root_path if root_path.is_dir() else root_path.parent
    for anc in (start, *start.parents):
        if (anc / ".stigmerig" / "rig.json").is_file():
            return anc / ".stigmerig"
    return resolve_rig_dir(None)


def _load_health_rig_defaults(args: argparse.Namespace, root_path: Path) -> tuple[dict[str, Any], Path]:
    """Load rig scan exclusions and sentinel defaults for health subcommands."""
    from stigmerig.traps import load_rig_config

    rig_dir = _resolve_health_rig_dir(args, root_path)
    cfg = load_rig_config(rig_dir)
    return (
        {
            "extra_pruned_dirs": (*cfg["scan"]["exclude_dirs"], *cfg["scan"]["exclude_rel_prefixes"]),
            "sentinel_files": cfg["scan"]["sentinel_files"],
        },
        rig_dir.parent.resolve(),
    )


def _single_file_blocked(file_path: Path, base_root: Path, opts: dict[str, Any]) -> bool:
    """Return True if a single target file is blocked by prune rules or sentinel files."""
    parts, prefs, sentinels = _build_filter_sets(opts)
    if file_path.is_relative_to(base_root):
        return _path_blocked(base_root, file_path.relative_to(base_root).as_posix(), parts, prefs, sentinels)
    return any(p.lower() in parts for p in file_path.parts[:-1]) or any(
        (anc / s).is_file() for anc in file_path.parents for s in sentinels
    )


def _resolve_health_root(args: argparse.Namespace) -> Path:
    """Resolve health target root; re-root only on explicit --rig-dir when --root is omitted."""
    raw_arg = getattr(args, "root", None) or getattr(args, "path", None)
    if raw_arg is None:
        explicit_rig = getattr(args, "rig_dir", None)
        if explicit_rig:
            from stigmerig.traps import resolve_rig_dir

            return resolve_rig_dir(explicit_rig).parent.resolve()
        return Path(".").resolve()
    raw = Path(raw_arg)
    if not raw.is_absolute() and not raw.exists():
        explicit = getattr(args, "rig_dir", None)
        if explicit:
            from stigmerig.traps import resolve_rig_dir

            cand = resolve_rig_dir(explicit).parent / raw
            if cand.exists():
                return cand.resolve()
    return raw.resolve()


def run_health_command(args: argparse.Namespace) -> int:
    """Execute `stigmerig health` subcommand and return CLI exit code."""
    cmd = getattr(args, "health_command", "")
    if cmd == "diff":
        root = _resolve_health_root(args)
        defaults, _ = _load_health_rig_defaults(args, root)
        res = audit_git_diff(
            str(root),
            base_ref=args.base,
            target_ref=args.target,
            max_loc=args.max_loc,
            max_cc=args.max_cc,
            max_params=args.max_params,
            min_clone_stmts=args.min_clone_stmts,
            **defaults,
        )
        return _emit_result(res, bool(getattr(args, "json", False)))
    if cmd == "scan":
        return _run_scan(args)
    if cmd == "topology":
        return _run_topology(args)
    return 1


def _run_scan(args: argparse.Namespace) -> int:
    """Scan all source files under args.root against ceilings and cross-module clones."""
    root = _resolve_health_root(args)
    defaults, base_root = _load_health_rig_defaults(args, root)
    files = (
        ([] if _single_file_blocked(root, base_root, defaults) else [root])
        if root.is_file()
        else _collect_scan_files(root, defaults)
    )
    violations: list[dict[str, Any]] = []
    max_cc, units_checked = 0, 0
    limits = {"max_loc": args.max_loc, "max_cc": args.max_cc, "max_params": args.max_params}
    for f in files:
        rel = f.name if root.is_file() else f.relative_to(root).as_posix()
        for unit in measure_units(f):
            units_checked += 1
            max_cc = max(max_cc, int(unit["cc"]))
            violations.extend(_evaluate_unit_ratchet(rel, unit, None, limits))
    clones = find_cross_module_clones(files, min_statements=args.min_clone_stmts)
    payload: dict[str, Any] = {
        "ok": len(violations) == 0 and len(clones) == 0,
        "violations": violations,
        "clones": clones,
        "units_checked": units_checked,
        "max_unit_cc": max_cc,
    }
    if int(getattr(args, "churn_days", 0)) > 0:
        payload["churn"] = compute_git_churn(root if root.is_dir() else root.parent, days=args.churn_days, **defaults)
    return _emit_result(payload, bool(getattr(args, "json", False)))


def _collect_scan_files(root: Path, opts: dict[str, Any] | None = None) -> list[Path]:
    """Collect non-pruned Core-4 source files under root."""
    return [p for p, _ in _iter_unpruned_source_files(root, root, opts or {})]


def _evaluate_orphans_gate(args: argparse.Namespace, graph: Any, root: Path) -> tuple[list[dict[str, Any]] | None, bool]:
    """Compute optional orphan report and failure boolean for aged orphans."""
    want_orphans = bool(getattr(args, "orphans", False) or getattr(args, "fail_on_orphans", False))
    if not want_orphans:
        return None, False
    from stigmerig.topology import find_orphan_modules

    orphans = find_orphan_modules(str(root), graph)
    min_age = int(getattr(args, "min_age_days", 90))
    aged = [o for o in orphans if o.get("age_days") is not None and o["age_days"] >= min_age]
    return orphans, bool(getattr(args, "fail_on_orphans", False) and aged)


def _run_topology(args: argparse.Namespace) -> int:
    """Run polyglot topology analysis and enforce optional cycle/fan-in/orphan gates."""
    root = _resolve_health_root(args)
    defaults, _ = _load_health_rig_defaults(args, root)
    graph, _ = build_polyglot_topology(
        str(root),
        include_lazy_imports=bool(args.include_lazy_imports),
        extra_pruned_dirs=defaults["extra_pruned_dirs"],
        sentinel_files=defaults["sentinel_files"],
    )
    metrics = compute_topology_metrics(graph)
    max_fan = max(metrics["in_degree"].values(), default=0)
    cycle_fail = bool(args.fail_on_cycles) and len(metrics["cycles"]) > 0
    fan_fail = args.max_fan_in is not None and max_fan > int(args.max_fan_in)
    orphans, orphan_fail = _evaluate_orphans_gate(args, graph, root)
    payload: dict[str, Any] = {
        "ok": not (cycle_fail or fan_fail or orphan_fail),
        "total_nodes": metrics["total_nodes"],
        "total_edges": metrics["total_edges"],
        "cycles": metrics["cycles"],
        "deferred_cycles": metrics["deferred_cycles"],
        "max_fan_in": max_fan,
        "component_independence": metrics["component_independence"],
        "component_balance_gini": metrics["component_balance_gini"],
    }
    if orphans is not None:
        payload["orphans"] = orphans
    if bool(getattr(args, "co_change", False)):
        from stigmerig.topology import CoChangeConfig, find_co_change_pairs

        cfg = CoChangeConfig(
            days=int(args.co_change_days),
            min_co_commits=int(args.min_co_commits),
            min_coupling=float(args.min_coupling),
            max_files_per_commit=int(args.max_commit_files),
            extra_pruned_dirs=defaults["extra_pruned_dirs"],
            sentinel_files=defaults["sentinel_files"],
        )
        payload["co_change"] = find_co_change_pairs(str(root), graph, cfg)
    return _emit_result(payload, bool(getattr(args, "json", False)))


def _emit_result(payload: dict[str, Any], as_json: bool) -> int:
    """Print JSON or compact text summary and return 0 on ok else 1."""
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(json.dumps(payload))
    return 0 if payload.get("ok", True) else 1
