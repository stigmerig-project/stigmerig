"""Zero-dependency Core-4 polyglot dependency topology engine for StigmeRig."""

from __future__ import annotations

from stigmerig.result_types import log_suppressed_error

import ast
from collections import deque
from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
import time
from typing import Any, Iterable, Iterator, Sequence

from stigmerig.safe_io import run_git_bounded
from stigmerig.traps import DEFAULT_PRUNED_DIRS, _is_link_or_junction


TOPOLOGY_EXTENSIONS: frozenset[str] = frozenset({
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".rs", ".go",
})
_TS_EXTENSIONS: tuple[str, ...] = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
_TS_IMPORT_RE = re.compile(
    r"(?:import|export)\s+(?:type\s+)?(?:[\w*{}\s,]+\s+from\s+)?['\"]([^'\"]+)['\"]"
    r"|require\(\s*['\"]([^'\"]+)['\"]\s*\)"
)
_TS_DYN_IMPORT_RE = re.compile(r"\bimport\(\s*['\"]([^'\"]+)['\"]\s*\)")
_RUST_MOD_RE = re.compile(r"^\s*(?:pub\s+(?:\([^)]+\)\s+)?)?mod\s+([A-Za-z_]\w*)\s*;", re.M)
_RUST_USE_RE = re.compile(r"^\s*(?:pub\s+(?:\([^)]+\)\s+)?)?use\s+([^;]+);", re.M)
_GO_SINGLE_IMPORT_RE = re.compile(r'^\s*import\s+(?:[A-Za-z_]\w*|\.|_)?\s*"([^"]+)"', re.M)
_GO_BLOCK_IMPORT_RE = re.compile(r'\bimport\s*\(([^)]*)\)', re.S)
_GO_QUOTED_RE = re.compile(r'"([^"]+)"')


class _PolyglotDiGraph:
    """Lightweight directed graph compatible with networkx DiGraph core calls."""

    def __init__(self) -> None:
        """Initialize adjacency sets and node attribute storage."""
        self._adj: dict[str, set[str]] = {}
        self._pred: dict[str, set[str]] = {}
        self._attrs: dict[str, dict[str, Any]] = {}

    def add_node(self, node: str, **attrs: Any) -> None:
        """Add or update a graph node with optional attributes."""
        self._adj.setdefault(node, set())
        self._pred.setdefault(node, set())
        meta = self._attrs.setdefault(node, {})
        meta.update(attrs)

    def add_edge(self, u: str, v: str) -> None:
        """Add directed edge u -> v, creating missing endpoint nodes."""
        if u not in self._adj:
            self.add_node(u)
        if v not in self._adj:
            self.add_node(v)
        self._adj[u].add(v)
        self._pred[v].add(u)

    def has_edge(self, u: str, v: str) -> bool:
        """Return True when directed edge u -> v is present."""
        return v in self._adj.get(u, ())

    def nodes(self, data: bool = False) -> list[Any]:
        """Return ordered node ids or (node, attr_dict) pairs."""
        keys = sorted(self._adj.keys())
        if data:
            return [(k, dict(self._attrs.get(k, {}))) for k in keys]
        return keys

    def __iter__(self) -> Iterator[str]:
        """Iterate over sorted node identifiers."""
        return iter(sorted(self._adj.keys()))

    def __len__(self) -> int:
        """Return number of nodes in the graph."""
        return len(self._adj)

    def __contains__(self, node: object) -> bool:
        """Return True when node exists in the graph."""
        return isinstance(node, str) and node in self._adj

    def successors(self, node: str) -> list[str]:
        """Return sorted direct outgoing neighbors of node."""
        return sorted(self._adj.get(node, ()))

    def predecessors(self, node: str) -> list[str]:
        """Return sorted direct incoming neighbors of node."""
        return sorted(self._pred.get(node, ()))

    def in_degree(self, node: str) -> int:
        """Return incoming edge count for node."""
        return len(self._pred.get(node, ()))

    def out_degree(self, node: str) -> int:
        """Return outgoing edge count for node."""
        return len(self._adj.get(node, ()))

    def number_of_edges(self) -> int:
        """Return total directed edges in the graph."""
        return sum(len(targets) for targets in self._adj.values())


def _is_pruned(rel_posix: str, pruned_parts: set[str], pruned_prefixes: tuple[str, ...]) -> bool:
    """Return True if a relative POSIX path hits pruned dirs or prefixes."""
    low = rel_posix.lower().strip("/")
    parts = [p for p in low.split("/") if p]
    if any(part in pruned_parts for part in parts):
        return True
    return any(low == pref or low.startswith(f"{pref}/") for pref in pruned_prefixes)


def _walk_source_files(
    root: Path,
    extra_pruned_dirs: Sequence[str] = (),
    sentinel_files: Sequence[str] = (),
) -> list[Path]:
    """Walk Core-4 source files while honoring pruned dirs and sentinel files."""
    if root.is_file():
        return [root] if root.suffix.lower() in TOPOLOGY_EXTENSIONS else []
    pruned_parts = {p.lower() for p in DEFAULT_PRUNED_DIRS}
    pruned_prefixes: list[str] = []
    for raw in extra_pruned_dirs:
        norm = str(raw).replace("\\", "/").strip("/").lower()
        if "/" in norm:
            pruned_prefixes.append(norm)
        elif norm:
            pruned_parts.add(norm)
    sentinels = {str(s).lower() for s in sentinel_files if s}
    return _scan_dir_tree(root, pruned_parts, tuple(pruned_prefixes), sentinels)


def _scan_dir_tree(
    root: Path,
    pruned_parts: set[str],
    pruned_prefixes: tuple[str, ...],
    sentinels: set[str],
) -> list[Path]:
    """Recursively collect source files with sentinel directory skipping."""
    if _is_link_or_junction(root):
        return []
    collected: list[Path] = []
    queue: deque[Path] = deque([root])
    while queue:
        curr = queue.popleft()
        try:
            entries = sorted(curr.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            continue
        if sentinels and any(not _is_link_or_junction(e) and e.is_file() and e.name.lower() in sentinels for e in entries):
            continue
        for entry in entries:
            if _is_link_or_junction(entry):
                continue
            rel = entry.relative_to(root).as_posix()
            if entry.is_dir():
                if not _is_pruned(rel, pruned_parts, pruned_prefixes):
                    queue.append(entry)
            elif entry.is_file() and entry.suffix.lower() in TOPOLOGY_EXTENSIONS:
                collected.append(entry)
    return collected


def _strip_c_comments(text: str) -> str:
    """Remove // and /* */ comments and Rust #[cfg(test)] blocks, preserving lines."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i = _skip_line(text, i, out)
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i = _skip_block_comment(text, i, out)
        elif ch in ('"', "'", "`"):
            i = _copy_string_literal(text, i, out)
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _skip_line(text: str, idx: int, out: list[str]) -> int:
    """Advance past a single-line comment while keeping trailing newline."""
    end = text.find("\n", idx)
    return len(text) if end == -1 else end


def _skip_block_comment(text: str, idx: int, out: list[str]) -> int:
    """Advance past /* ... */ comment while preserving embedded newlines."""
    end = text.find("*/", idx + 2)
    chunk = text[idx:] if end == -1 else text[idx:end + 2]
    out.append("\n" * chunk.count("\n"))
    return len(text) if end == -1 else end + 2


def _copy_string_literal(text: str, idx: int, out: list[str]) -> int:
    """Copy a quoted literal unchanged so comment markers inside strings are kept."""
    quote = text[idx]
    out.append(quote)
    i = idx + 1
    n = len(text)
    while i < n:
        ch = text[i]
        out.append(ch)
        if ch == "\\" and quote != "`" and i + 1 < n:
            i += 1
            out.append(text[i])
        elif ch == quote:
            return i + 1
        i += 1
    return n


def _mask_rust_cfg_test(text: str) -> str:
    """Replace Rust #[cfg(test)] blocks with newlines to match line numbers."""
    pattern = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
    parts: list[str] = []
    pos = 0
    for match in pattern.finditer(text):
        if match.start() < pos:
            continue
        parts.append(text[pos:match.start()])
        brace = text.find("{", match.end())
        semi = text.find(";", match.end())
        if semi != -1 and (brace == -1 or semi < brace):
            parts.append("\n" * text[match.start():semi + 1].count("\n"))
            pos = semi + 1
        elif brace != -1:
            end_brace = _find_matching_brace(text, brace)
            parts.append("\n" * text[match.start():end_brace].count("\n"))
            pos = end_brace
        else:
            pos = match.end()
    parts.append(text[pos:])
    return "".join(parts)


def _find_matching_brace(text: str, open_idx: int) -> int:
    """Return index right after the brace matching text[open_idx]."""
    depth = 0
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in ('"', "`"):
            i = _skip_quoted_only(text, i)
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth <= 0:
                return i + 1
        i += 1
    return n


def _skip_quoted_only(text: str, idx: int) -> int:
    """Advance past a double-quoted or backtick string while scanning braces."""
    quote = text[idx]
    i = idx + 1
    n = len(text)
    while i < n:
        if text[i] == "\\" and quote != "`" and i + 1 < n:
            i += 2
            continue
        if text[i] == quote:
            return i + 1
        i += 1
    return n


def _collect_py_block_imports(stmts: list[ast.stmt], hard: list[str], deferred: list[str], in_fn: bool) -> None:
    """Walk Python AST statements separating module-scope vs function-local imports."""
    target = deferred if in_fn else hard
    for node in stmts:
        if isinstance(node, ast.Import):
            target.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            prefix = "." * int(node.level or 0)
            mod = node.module or ""
            if node.names and mod:
                for alias in node.names:
                    target.append(f"{prefix}{mod}:{alias.name}")
            elif node.names:
                for alias in node.names:
                    target.append(f"{prefix}:{alias.name}")
            else:
                target.append(f"{prefix}{mod}")
        else:
            _walk_py_children(node, hard, deferred, in_fn)


def _walk_py_children(node: ast.AST, hard: list[str], deferred: list[str], in_fn: bool) -> None:
    """Descend into compound Python blocks to extract nested imports."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        _collect_py_block_imports(node.body, hard, deferred, True)
        return
    if isinstance(node, ast.ClassDef):
        _collect_py_block_imports(node.body, hard, deferred, in_fn)
        return
    for attr in ("body", "orelse", "finalbody"):
        child_list = getattr(node, attr, None)
        if isinstance(child_list, list):
            _collect_py_block_imports(child_list, hard, deferred, in_fn)
    handlers = getattr(node, "handlers", None)
    if isinstance(handlers, list):
        for handler in handlers:
            _collect_py_block_imports(handler.body, hard, deferred, in_fn)


def _extract_python_imports(content: str) -> tuple[list[str], list[str]]:
    """Return (hard_imports, deferred_imports) specs for a Python source file."""
    hard: list[str] = []
    deferred: list[str] = []
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return hard, deferred
    _collect_py_block_imports(tree.body, hard, deferred, False)
    return hard, deferred


def _extract_ts_imports(content: str) -> tuple[list[str], list[str]]:
    """Return (hard_imports, deferred_imports) specs for TS/JS source code."""
    clean = _strip_c_comments(content)
    hard: list[str] = []
    for m in _TS_IMPORT_RE.finditer(clean):
        spec = m.group(1) or m.group(2)
        if spec:
            hard.append(spec)
    deferred = [m.group(1) for m in _TS_DYN_IMPORT_RE.finditer(clean) if m.group(1)]
    return hard, deferred


def _extract_rust_imports(content: str) -> tuple[list[str], list[str]]:
    """Return (hard_imports, deferred_imports) specs for Rust source code."""
    clean = _mask_rust_cfg_test(_strip_c_comments(content))
    hard: list[str] = []
    for m in _RUST_MOD_RE.finditer(clean):
        hard.append(f"mod:{m.group(1)}")
    for m in _RUST_USE_RE.finditer(clean):
        stmt = re.sub(r"\s+", "", m.group(1))
        for expanded in _expand_rust_use(stmt):
            hard.append(f"use:{expanded}")
    return hard, []


def _expand_rust_use(stmt: str) -> list[str]:
    """Expand shallow Rust use paths like crate::a::{b, c} into path strings."""
    if "{" not in stmt or "}" not in stmt:
        return [stmt.split(" as ", 1)[0]]
    head, rest = stmt.split("{", 1)
    inner = rest.rsplit("}", 1)[0]
    prefix = head.rstrip(":")
    results: list[str] = []
    for part in inner.split(","):
        item = part.strip().split(" as ", 1)[0]
        if item and item != "self":
            results.append(f"{prefix}::{item}" if prefix else item)
        elif item == "self" and prefix:
            results.append(prefix)
    return results


def _extract_go_imports(content: str) -> tuple[list[str], list[str]]:
    """Return (hard_imports, deferred_imports) package paths for Go source."""
    clean = _strip_c_comments(content)
    hard = [m.group(1) for m in _GO_SINGLE_IMPORT_RE.finditer(clean)]
    for blk in _GO_BLOCK_IMPORT_RE.finditer(clean):
        hard.extend(_GO_QUOTED_RE.findall(blk.group(1)))
    return hard, []


def _build_python_index(py_paths: list[str], root_name: str = "") -> dict[str, Any]:
    """Index Python modules by POSIX dotted path, package dir, and stem candidates."""
    dotted_map: dict[str, str] = {}
    stem_map: dict[str, list[str]] = {}
    for rel in py_paths:
        p = Path(rel)
        parts = list(p.with_suffix("").parts)
        dotted = ".".join(parts)
        dotted_map[dotted] = rel
        if parts and parts[-1] == "__init__":
            pkg = ".".join(parts[:-1])
            if pkg:
                dotted_map.setdefault(pkg, rel)
        stem_map.setdefault(p.stem, []).append(rel)
    for stem in stem_map:
        stem_map[stem].sort(key=lambda s: (len(s), s))
    return {"dotted": dotted_map, "stems": stem_map, "root_name": root_name}


def _resolve_python_spec(spec: str, importer: str, index: dict[str, Any]) -> str | None:
    """Resolve one Python import spec to a workspace-internal module path."""
    dots = len(spec) - len(spec.lstrip("."))
    rest = spec.lstrip(".")
    mod_part, _, name_part = rest.partition(":")
    if dots > 0:
        return _resolve_py_relative(importer, dots, mod_part, name_part, index["dotted"])
    candidates = [f"{mod_part}.{name_part}"] if mod_part and name_part else []
    if mod_part:
        candidates.append(mod_part)
    root_name = index.get("root_name", "")
    for cand in candidates:
        matched = _match_dotted_suffix(cand, index["dotted"], root_name)
        if matched and matched != importer:
            return matched
    if not mod_part:
        return _pick_best_stem(name_part, importer, index["stems"])
    if "." not in mod_part:
        return _pick_best_stem(mod_part, importer, index["stems"])
    return None


def _resolve_py_relative(
    importer: str, dots: int, mod_part: str, name_part: str, dotted_map: dict[str, str]
) -> str | None:
    """Resolve relative Python import (from . or ..) from importer directory."""
    imp_parts = list(Path(importer).parent.parts)
    if Path(importer).name == "__init__.py" and dots == 1:
        base_parts = imp_parts
    else:
        up = dots - 1
        base_parts = imp_parts[:-up] if up > 0 else imp_parts
    prefix = ".".join(base_parts)
    for tail in (f"{mod_part}.{name_part}" if mod_part and name_part else "", mod_part or name_part):
        cand = f"{prefix}.{tail}".strip(".") if tail else prefix
        if cand in dotted_map and dotted_map[cand] != importer:
            return dotted_map[cand]
    return None


def _match_dotted_suffix(dotted: str, dotted_map: dict[str, str], root_name: str = "") -> str | None:
    """Match an exact, src/-prefixed, or scan-root-stripped dotted Python module name."""
    if dotted in dotted_map:
        return dotted_map[dotted]
    if root_name and dotted.startswith(f"{root_name}."):
        stripped = dotted[len(root_name) + 1:]
        if stripped in dotted_map:
            return dotted_map[stripped]
    suffix = f".{dotted}"
    matches = [path for key, path in dotted_map.items() if key.endswith(suffix)]
    if not matches and "." in dotted:
        # Handle workspace-root imports (e.g. from pkg.sub.mod) when scanning a child subtree (sub.mod).
        matches = [path for key, path in dotted_map.items() if "." in key and dotted.endswith(f".{key}")]
    if not matches:
        return None
    matches.sort(key=lambda p: (len(p), p))
    return matches[0]


def _pick_best_stem(stem: str, importer: str, stem_map: dict[str, list[str]]) -> str | None:
    """Resolve bare stem preferring importer's directory, then shortest path."""
    cands = [c for c in stem_map.get(stem, ()) if c != importer]
    if not cands:
        return None
    imp_dir = Path(importer).parent.as_posix()
    same_dir = [c for c in cands if Path(c).parent.as_posix() == imp_dir]
    if same_dir:
        return same_dir[0]
    return cands[0]


def _resolve_ts_spec(spec: str, importer: str, known: set[str]) -> str | None:
    """Resolve a TS/JS relative module specifier to a scanned file path."""
    if not spec.startswith("."):
        return None
    imp_dir = Path(importer).parent
    raw = (imp_dir / spec).as_posix()
    norm = _normalize_posix(raw)
    if norm in known:
        return norm
    if norm.endswith(".js") or norm.endswith(".jsx"):
        ts_swap = norm[:-3] + ".ts" if norm.endswith(".js") else norm[:-4] + ".tsx"
        if ts_swap in known:
            return ts_swap
    for ext in _TS_EXTENSIONS:
        if f"{norm}{ext}" in known:
            return f"{norm}{ext}"
        if f"{norm}/index{ext}" in known:
            return f"{norm}/index{ext}"
    return None


def _normalize_posix(posix_path: str) -> str:
    """Collapse . and .. segments cleanly without touching filesystem."""
    parts: list[str] = []
    for part in posix_path.split("/"):
        if not part or part == ".":
            continue
        if part == ".." and parts and parts[-1] != "..":
            parts.pop()
        else:
            parts.append(part)
    return "/".join(parts)


def _find_rust_crate_prefix(rel: str, rs_files: set[str]) -> str:
    """Determine crate root directory containing lib.rs or main.rs."""
    curr = Path(rel).parent
    while str(curr) != ".":
        pref = curr.as_posix()
        if f"{pref}/lib.rs" in rs_files or f"{pref}/main.rs" in rs_files:
            return pref
        curr = curr.parent
    return ""


def _resolve_rust_spec(spec: str, importer: str, rs_files: set[str]) -> str | None:
    """Resolve Rust mod:: or use crate::/super::/self:: path to .rs node."""
    imp_path = Path(importer)
    crate_root = _find_rust_crate_prefix(importer, rs_files)
    if spec.startswith("mod:"):
        mod_name = spec[4:]
        base = imp_path.parent if imp_path.name in {"lib.rs", "main.rs", "mod.rs"} else imp_path.with_suffix("")
        return _match_rust_dir_or_file(base.as_posix().strip("."), [mod_name], rs_files)
    use_path = spec[4:] if spec.startswith("use:") else spec
    segs = [s for s in use_path.split("::") if s and s != "*"]
    if not segs:
        return None
    if segs[0] == "crate":
        return _match_rust_dir_or_file(crate_root, segs[1:], rs_files)
    if segs[0] == "self":
        return _match_rust_dir_or_file(imp_path.parent.as_posix().strip("."), segs[1:], rs_files)
    if segs[0] == "super":
        parent_dir = imp_path.parent.parent.as_posix().strip(".")
        return _match_rust_dir_or_file("" if parent_dir == "." else parent_dir, segs[1:], rs_files)
    return None


def _match_rust_dir_or_file(base_dir: str, segs: list[str], rs_files: set[str]) -> str | None:
    """Walk candidate prefixes matching name.rs or name/mod.rs in rs_files."""
    prefix = "" if base_dir == "." else base_dir
    for end in range(len(segs), 0, -1):
        sub = "/".join(segs[:end])
        joined = f"{prefix}/{sub}".strip("/") if prefix else sub
        for cand in (f"{joined}.rs", f"{joined}/mod.rs"):
            if cand in rs_files:
                return cand
    return None


def _read_go_modules(root: Path, go_files: list[Path]) -> dict[Path, str]:
    """Find go.mod module declarations covering discovered Go source files."""
    mod_map: dict[Path, str] = {}
    for gf in go_files:
        curr = gf.parent
        while curr >= root:
            gomod = curr / "go.mod"
            if curr not in mod_map and gomod.is_file():
                for line in gomod.read_text(encoding="utf-8", errors="replace").splitlines():
                    m = re.match(r"^\s*module\s+(\S+)", line)
                    if m:
                        mod_map[curr] = m.group(1)
                        break
            if curr == root:
                break
            curr = curr.parent
    return mod_map


def _go_node_and_modpath(gf: Path, root: Path, mod_map: dict[Path, str]) -> tuple[str, str, Path]:
    """Return (pkg_node_id, go_module_name, go_module_root) for a Go file."""
    pkg_dir = gf.parent
    node_id = "." if pkg_dir == root else pkg_dir.relative_to(root).as_posix()
    curr = pkg_dir
    while curr >= root:
        if curr in mod_map:
            return node_id, mod_map[curr], curr
        if curr == root:
            break
        curr = curr.parent
    return node_id, "", root


def _add_language_nodes_and_edges(
    root: Path,
    files: list[Path],
    graph: _PolyglotDiGraph,
    meta: dict[str, dict[str, Any]],
    include_lazy: bool,
) -> None:
    """Parse Core-4 files, populate node metadata, and add resolved edges."""
    py_rels = [f.relative_to(root).as_posix() for f in files if f.suffix.lower() == ".py"]
    ts_rels = {f.relative_to(root).as_posix() for f in files if f.suffix.lower() in _TS_EXTENSIONS}
    rs_rels = {f.relative_to(root).as_posix() for f in files if f.suffix.lower() == ".rs"}
    go_files = [f for f in files if f.suffix.lower() == ".go" and not f.name.endswith("_test.go")]
    py_index = _build_python_index(py_rels, root_name=root.name)
    raw_specs: dict[str, tuple[str, list[str], list[str]]] = {}

    for fpath in files:
        suf = fpath.suffix.lower()
        if suf == ".go":
            continue
        rel = fpath.relative_to(root).as_posix()
        lang = "python" if suf == ".py" else ("rust" if suf == ".rs" else "typescript")
        text = fpath.read_text(encoding="utf-8", errors="replace")
        if lang == "python":
            hard, deferred = _extract_python_imports(text)
        elif lang == "rust":
            hard, deferred = _extract_rust_imports(text)
        else:
            hard, deferred = _extract_ts_imports(text)
        raw_specs[rel] = (lang, hard, deferred)
        meta[rel] = {"language": lang, "loc": len(text.splitlines()), "hard_targets": [], "deferred_targets": []}
        graph.add_node(rel, language=lang, loc=len(text.splitlines()))

    resolvers = {"py": py_index, "ts": ts_rels, "rs": rs_rels}
    _resolve_file_edges(raw_specs, resolvers, graph, meta, include_lazy)
    if go_files:
        _add_go_package_edges(root, go_files, graph, meta)


def _resolve_file_edges(
    raw_specs: dict[str, tuple[str, list[str], list[str]]],
    resolvers: dict[str, Any],
    graph: _PolyglotDiGraph,
    meta: dict[str, dict[str, Any]],
    include_lazy: bool,
) -> None:
    """Resolve raw per-file imports into concrete graph edges and metadata."""
    for rel, (lang, hard_list, def_list) in raw_specs.items():
        hard_targets: list[str] = []
        def_targets: list[str] = []
        for spec in hard_list:
            tgt = _resolve_one(lang, spec, rel, resolvers)
            if tgt and tgt != rel:
                hard_targets.append(tgt)
                graph.add_edge(rel, tgt)
        for spec in def_list:
            tgt = _resolve_one(lang, spec, rel, resolvers)
            if tgt and tgt != rel:
                def_targets.append(tgt)
                if include_lazy:
                    graph.add_edge(rel, tgt)
        meta[rel]["hard_targets"] = sorted(set(hard_targets))
        meta[rel]["deferred_targets"] = sorted(set(def_targets))
        graph.add_node(rel, deferred_targets=meta[rel]["deferred_targets"])


def _resolve_one(lang: str, spec: str, rel: str, resolvers: dict[str, Any]) -> str | None:
    """Dispatch single import spec resolution by language."""
    if lang == "python":
        return _resolve_python_spec(spec, rel, resolvers["py"])
    if lang == "rust":
        return _resolve_rust_spec(spec, rel, resolvers["rs"])
    return _resolve_ts_spec(spec, rel, resolvers["ts"])


def _add_go_package_edges(
    root: Path, go_files: list[Path], graph: _PolyglotDiGraph, meta: dict[str, dict[str, Any]]
) -> None:
    """Aggregate Go non-test files into package-directory nodes and resolve edges."""
    mod_map = _read_go_modules(root, go_files)
    pkg_nodes: dict[str, tuple[str, Path, list[str], int]] = {}
    for gf in go_files:
        node_id, mod_name, mod_root = _go_node_and_modpath(gf, root, mod_map)
        text = gf.read_text(encoding="utf-8", errors="replace")
        hard, _ = _extract_go_imports(text)
        _, _, prev_imps, prev_loc = pkg_nodes.get(node_id, (mod_name, mod_root, [], 0))
        pkg_nodes[node_id] = (mod_name, mod_root, prev_imps + hard, prev_loc + len(text.splitlines()))
        graph.add_node(node_id, language="go", loc=prev_loc + len(text.splitlines()))
    known_pkgs = set(pkg_nodes.keys())
    for node_id, (mod_name, mod_root, imps, loc) in pkg_nodes.items():
        targets: set[str] = set()
        for imp in imps:
            if mod_name and imp.startswith(f"{mod_name}/"):
                sub = imp[len(mod_name) + 1:]
                mod_rel_prefix = "." if mod_root == root else mod_root.relative_to(root).as_posix()
                cand = sub if mod_rel_prefix == "." else f"{mod_rel_prefix}/{sub}"
                if cand in known_pkgs and cand != node_id:
                    targets.add(cand)
                    graph.add_edge(node_id, cand)
        meta[node_id] = {"language": "go", "loc": loc, "hard_targets": sorted(targets), "deferred_targets": []}


def build_polyglot_topology(
    root: Path | str,
    include_lazy_imports: bool = False,
    extra_pruned_dirs: Sequence[str] = (),
    sentinel_files: Sequence[str] = (),
) -> tuple[_PolyglotDiGraph, dict[str, dict[str, Any]]]:
    """Scan a workspace tree and build Core-4 polyglot dependency topology."""
    root_path = Path(root).resolve()
    graph = _PolyglotDiGraph()
    meta: dict[str, dict[str, Any]] = {}
    if not root_path.exists():
        return graph, meta
    files = _walk_source_files(root_path, extra_pruned_dirs=extra_pruned_dirs, sentinel_files=sentinel_files)
    _add_language_nodes_and_edges(root_path, files, graph, meta, include_lazy_imports)
    return graph, meta


def _compute_pagerank(graph: Any, focus_files: Sequence[str] | None = None) -> dict[str, float]:
    """Compute power-iteration PageRank using pure Python stdlib."""
    nodes = list(graph.nodes())
    n = len(nodes)
    if n == 0:
        return {}
    valid_focus = {f for f in (focus_files or ()) if f in nodes}
    pers = {u: (1.0 / len(valid_focus) if u in valid_focus else 0.0) for u in nodes} if valid_focus else {u: 1.0 / n for u in nodes}
    ranks = dict(pers)
    alpha = 0.85
    for _ in range(100):
        dangling = sum(ranks[u] for u in nodes if len(list(graph.successors(u))) == 0)
        nxt = {u: (1.0 - alpha) * pers[u] + alpha * dangling * pers[u] for u in nodes}
        for u in nodes:
            succs = list(graph.successors(u))
            if succs:
                share = alpha * ranks[u] / len(succs)
                for v in succs:
                    nxt[v] += share
        if sum(abs(nxt[u] - ranks[u]) for u in nodes) < 1e-6 * n:
            return nxt
        ranks = nxt
    return ranks


def _tarjan_sccs(nodes: list[str], adj: dict[str, list[str]]) -> list[list[str]]:
    """Return strongly connected components via iterative/recursive Tarjan DFS."""
    index = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    sccs: list[list[str]] = []

    def strongconnect(v: str) -> None:
        nonlocal index
        indices[v] = lowlink[v] = index
        index += 1
        stack.append(v)
        on_stack.add(v)
        for w in adj.get(v, ()):
            if w not in indices:
                strongconnect(w)
                lowlink[v] = min(lowlink[v], lowlink[w])
            elif w in on_stack:
                lowlink[v] = min(lowlink[v], indices[w])
        if lowlink[v] == indices[v]:
            comp: list[str] = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            sccs.append(comp)

    for node in nodes:
        if node not in indices:
            strongconnect(node)
    return sccs


def _find_cycles_in_graph(graph: Any, max_cycles: int = 100) -> tuple[list[list[str]], set[str]]:
    """Detect representative simple cycles inside non-trivial SCCs."""
    nodes = sorted(list(graph.nodes()))
    adj = {u: sorted([v for v in graph.successors(u) if v != u]) for u in nodes}
    sccs = _tarjan_sccs(nodes, adj)
    cycles: list[list[str]] = []
    cyclic_nodes: set[str] = set()
    for comp in sccs:
        if len(comp) < 2:
            continue
        cyclic_nodes.update(comp)
        _extract_scc_cycles(sorted(comp), adj, cycles, max_cycles)
    return cycles, cyclic_nodes


def _extract_scc_cycles(
    comp: list[str], adj: dict[str, list[str]], cycles: list[list[str]], max_cycles: int
) -> None:
    """Find shortest unique cycles rooted at each node inside one SCC."""
    comp_set = set(comp)
    seen_keys: set[tuple[str, ...]] = set()
    for start in comp:
        if len(cycles) >= max_cycles:
            return
        found = _bfs_shortest_cycle(start, comp_set, adj)
        if found:
            min_idx = min(range(len(found)), key=lambda i: found[i])
            canon = tuple(found[min_idx:] + found[:min_idx])
            if canon not in seen_keys:
                seen_keys.add(canon)
                cycles.append(list(canon))


def _bfs_shortest_cycle(start: str, comp_set: set[str], adj: dict[str, list[str]]) -> list[str] | None:
    """Find shortest directed cycle returning to start inside comp_set."""
    queue: deque[list[str]] = deque([[start]])
    visited: set[str] = set()
    while queue:
        path = queue.popleft()
        curr = path[-1]
        for nxt in adj.get(curr, ()):
            if nxt == start and len(path) >= 2:
                return path
            if nxt in comp_set and nxt not in visited:
                visited.add(nxt)
                queue.append(path + [nxt])
    return None


def _compute_gini(nodes: list[str]) -> float:
    """Compute Gini balance coefficient across top-level component node counts."""
    if len(nodes) <= 1:
        return 0.0
    buckets: dict[str, int] = {}
    for node in nodes:
        comp = node.split("/", 1)[0] if "/" in node else "(root)"
        buckets[comp] = buckets.get(comp, 0) + 1
    vals = sorted(buckets.values())
    k = len(vals)
    total = sum(vals)
    if k <= 1 or total == 0:
        return 0.0
    weighted = sum((2 * (i + 1) - k - 1) * val for i, val in enumerate(vals))
    return round(weighted / (k * total), 4)


def _build_full_with_deferred(graph: Any) -> _PolyglotDiGraph:
    """Build combined hard+deferred graph from stored node attributes."""
    full = _PolyglotDiGraph()
    for node in graph.nodes():
        full.add_node(node)
    for node in graph.nodes():
        for nxt in graph.successors(node):
            full.add_edge(node, nxt)
        attrs = graph.nodes[node] if hasattr(graph, "nodes") and isinstance(getattr(graph, "_attrs", None), dict) is False else {}
        deferred = graph._attrs.get(node, {}).get("deferred_targets", []) if hasattr(graph, "_attrs") else attrs.get("deferred_targets", [])
        for nxt in deferred:
            full.add_edge(node, nxt)
    return full


def compute_topology_metrics(
    graph: Any,
    focus_files: Sequence[str] | None = None,
    full_graph: Any | None = None,
) -> dict[str, Any]:
    """Compute PageRank, hard/deferred cycles, degrees, independence, and Gini."""
    nodes = list(graph.nodes())
    pagerank = _compute_pagerank(graph, focus_files=focus_files)
    cycles, cyclic_nodes = _find_cycles_in_graph(graph)
    deferred_graph = full_graph if full_graph is not None else _build_full_with_deferred(graph)
    all_cycles, _ = _find_cycles_in_graph(deferred_graph)
    hard_keys = {tuple(c) for c in cycles}
    deferred_cycles = [c for c in all_cycles if tuple(c) not in hard_keys]
    in_degree = {u: len(list(graph.predecessors(u))) for u in nodes}
    out_degree = {u: len(list(graph.successors(u))) for u in nodes}
    total = len(nodes)
    independence = round((total - len(cyclic_nodes)) / total, 4) if total else 1.0
    return {
        "pagerank": pagerank,
        "cycles": cycles,
        "deferred_cycles": deferred_cycles,
        "in_degree": in_degree,
        "out_degree": out_degree,
        "total_nodes": total,
        "total_edges": sum(out_degree.values()),
        "component_independence": independence,
        "component_balance_gini": _compute_gini(nodes),
    }


def get_module_blast_radius(graph: Any, target: str) -> list[str]:
    """Return sorted transitive dependents reaching target via predecessors BFS."""
    if target not in graph:
        return []
    visited: set[str] = set()
    queue: deque[str] = deque(graph.predecessors(target))
    while queue:
        curr = queue.popleft()
        if curr == target or curr in visited:
            continue
        visited.add(curr)
        queue.extend(graph.predecessors(curr))
    return sorted(visited)


def _exported_python_ast_map(source: str) -> dict[str, str] | None:
    """Map top-level exported def/async-def/class names to location-free AST dumps."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    out: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not node.name.startswith("_"):
                out[node.name] = ast.dump(node, annotate_fields=True, include_attributes=False)
    return out


def diff_exported_python_symbols(old_source: str | None, new_source: str) -> list[str]:
    """Return sorted exported top-level Python symbol names added, modified, or removed."""
    new_map = _exported_python_ast_map(new_source)
    if new_map is None:
        return []
    if old_source is None:
        return sorted(new_map.keys())
    old_map = _exported_python_ast_map(old_source)
    if old_map is None:
        return []
    changed = {name for name, dump in new_map.items() if old_map.get(name) != dump}
    removed = {name for name in old_map if name not in new_map}
    return sorted(changed | removed)


_ORPHAN_SKIP_BASES: frozenset[str] = frozenset({"__init__.py", "__main__.py", "cli.py"})
_ORPHAN_SKIP_STEMS: frozenset[str] = frozenset({"main", "index"})
_ORPHAN_TEST_RE: re.Pattern[str] = re.compile(
    r"^(?:test_.*|.*_test|.*\.test|.*\.spec)\.[A-Za-z0-9]+$", re.IGNORECASE
)


def _read_pyproject_script_modules(root_path: Path) -> set[str]:
    """Return module slash-paths declared in [project.scripts] of nearby pyproject.toml."""
    for base in (root_path, root_path.parent, root_path.parent.parent):
        cand = base / "pyproject.toml"
        if cand.is_file():
            return _parse_pyproject_scripts(cand.read_text(encoding="utf-8", errors="replace"))
    return set()


def _parse_pyproject_scripts(text: str) -> set[str]:
    """Extract module paths from [project.scripts] using tomllib or regex fallback."""
    modules: set[str] = set()
    try:
        import tomllib
    except ImportError:
        tomllib = None  # type: ignore[assignment]
    if tomllib is not None:
        try:
            scripts = tomllib.loads(text).get("project", {}).get("scripts", {})
            if isinstance(scripts, dict):
                for val in scripts.values():
                    if isinstance(val, str) and ":" in val:
                        modules.add(val.split(":", 1)[0].strip().replace(".", "/"))
                return modules
        except ValueError as exc:
            log_suppressed_error("topology.pyproject_parse", exc)
    in_scripts = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("["):
            in_scripts = line.lower() == "[project.scripts]"
        elif in_scripts and (m := re.match(r'^[^#=]+\s*=\s*["\']([A-Za-z0-9_.]+):', line)):
            modules.add(m.group(1).replace(".", "/"))
    return modules


def _has_python_main_guard(file_path: Path) -> bool:
    """Return True if Python file contains a top-level if __name__ == '__main__' guard."""
    try:
        tree = ast.parse(file_path.read_text(encoding="utf-8", errors="replace"), filename=str(file_path))
    except SyntaxError:
        return False
    for stmt in tree.body:
        if isinstance(stmt, ast.If) and isinstance(stmt.test, ast.Compare):
            names = [
                n.id for n in (stmt.test.left, *stmt.test.comparators)
                if isinstance(n, ast.Name)
            ]
            consts = [
                c.value for c in (stmt.test.left, *stmt.test.comparators)
                if isinstance(c, ast.Constant)
            ]
            if "__name__" in names and "__main__" in consts:
                return True
    return False


def _is_orphan_excluded(root_path: Path, rel: str, script_mods: set[str]) -> bool:
    """Return True if module path is an entrypoint, test, or __main__-guarded script."""
    parts = [p.lower() for p in rel.split("/") if p]
    if any(p in {"test", "tests", "__tests__"} for p in parts[:-1]):
        return True
    name_low = parts[-1] if parts else ""
    stem_low = Path(name_low).stem
    if name_low in _ORPHAN_SKIP_BASES or stem_low in _ORPHAN_SKIP_STEMS or _ORPHAN_TEST_RE.match(name_low):
        return True
    rel_no_ext = rel.rsplit(".", 1)[0]
    if any(rel_no_ext == mod or rel_no_ext.endswith(f"/{mod}") for mod in script_mods):
        return True
    return rel.endswith(".py") and _has_python_main_guard(root_path / rel)


def _git_file_age_days(root_path: Path, rel: str) -> int | None:
    """Return age in whole days since last git commit touching rel, or None if unavailable."""
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    try:
        proc = subprocess.run(
            ["git", "log", "-1", "--format=%ct", "--", rel],
            cwd=str(root_path),
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    raw = (proc.stdout or "").strip() if proc.returncode == 0 else ""
    if not raw.isdigit():
        return None
    return max(0, int((time.time() - int(raw)) // 86400))


def find_orphan_modules(root: Path | str, graph: Any) -> list[dict[str, Any]]:
    """Return non-entrypoint zero-inbound modules with last-commit git age in days."""
    root_path = Path(root).resolve()
    script_mods = _read_pyproject_script_modules(root_path)
    orphans: list[dict[str, Any]] = []
    for node in sorted(graph.nodes()):
        if graph.in_degree(node) != 0 or _is_orphan_excluded(root_path, node, script_mods):
            continue
        orphans.append({"path": node, "in_degree": 0, "age_days": _git_file_age_days(root_path, node)})
    return orphans


@dataclass(frozen=True)
class CoChangeConfig:
    """Configuration options for git temporal co-change coupling analysis."""

    days: int = 90
    min_co_commits: int = 3
    min_coupling: float = 0.5
    max_files_per_commit: int = 20
    limit: int = 20
    extra_pruned_dirs: tuple[str, ...] = ()
    sentinel_files: tuple[str, ...] = ()


def _append_co_change_commit(
    commits: list[list[str]],
    current: list[str] | None,
    max_files_per_commit: int,
) -> int:
    """Append commit file list unless oversized; return 1 if skipped as bulk."""
    if current is None:
        return 0
    if len(current) > max_files_per_commit:
        return 1
    if current:
        commits.append(current)
    return 0


def _collect_git_co_change_commits(
    root: Path,
    days: int,
    max_files_per_commit: int,
) -> tuple[list[list[str]], int]:
    """Collect commit file lists from bounded git log while skipping bulk commits."""
    prefix_proc = run_git_bounded(["rev-parse", "--show-prefix"], cwd=root)
    prefix = prefix_proc.stdout.strip().rstrip("/") if prefix_proc.returncode == 0 else ""
    prefix_slash = f"{prefix}/" if prefix else ""
    log_proc = run_git_bounded(
        ["-c", "core.quotepath=false", "log", f"--since={days}.days", "--name-only", "--pretty=format:COMMIT:%H", "--", "."],
        cwd=root,
    )
    if log_proc.returncode != 0:
        return [], 0
    commits: list[list[str]] = []
    current: list[str] | None = None
    skipped_bulk = 0
    for raw in log_proc.stdout.splitlines():
        line = raw.strip()
        if line.startswith("COMMIT:"):
            skipped_bulk += _append_co_change_commit(commits, current, max_files_per_commit)
            current = []
        elif line and current is not None:
            norm = line.replace("\\", "/")
            if not prefix_slash or norm.startswith(prefix_slash):
                current.append(norm[len(prefix_slash):] if prefix_slash else norm)
    skipped_bulk += _append_co_change_commit(commits, current, max_files_per_commit)
    return commits, skipped_bulk


def _map_commit_to_nodes(commit_files: Sequence[str], valid_nodes: set[str]) -> list[str]:
    """Filter commit paths against valid graph nodes (mapping .go files to package dirs)."""
    mapped: set[str] = set()
    for rel in commit_files:
        if rel in valid_nodes:
            mapped.add(rel)
        elif rel.endswith(".go"):
            parent = rel.rsplit("/", 1)[0] if "/" in rel else "."
            if parent in valid_nodes:
                mapped.add(parent)
    return sorted(mapped)


def _score_co_change_pairs(
    commits: Sequence[list[str]],
    graph: Any,
    cfg: CoChangeConfig,
) -> list[dict[str, Any]]:
    """Compute Jaccard co-change coupling pairs sorted with hidden coupling first."""
    node_counts: dict[str, int] = {}
    pair_counts: dict[tuple[str, str], int] = {}
    for nodes in commits:
        for node in nodes:
            node_counts[node] = node_counts.get(node, 0) + 1
        for idx, left in enumerate(nodes):
            for right in nodes[idx + 1:]:
                pair = (left, right)
                pair_counts[pair] = pair_counts.get(pair, 0) + 1
    pairs: list[dict[str, Any]] = []
    for (left, right), co_count in pair_counts.items():
        if co_count < cfg.min_co_commits:
            continue
        ca, cb = node_counts[left], node_counts[right]
        coupling = round(co_count / (ca + cb - co_count), 3)
        if coupling < cfg.min_coupling:
            continue
        has_edge = bool(graph.has_edge(left, right) or graph.has_edge(right, left))
        pairs.append({
            "a": left,
            "b": right,
            "co_commits": co_count,
            "commits_a": ca,
            "commits_b": cb,
            "coupling": coupling,
            "has_static_edge": has_edge,
        })
    pairs.sort(key=lambda p: (p["has_static_edge"], -p["coupling"], -p["co_commits"], p["a"], p["b"]))
    return pairs


def find_co_change_pairs(
    root: Path | str,
    graph: Any | None = None,
    config: CoChangeConfig | None = None,
) -> dict[str, Any]:
    """Detect files that change together in git history, highlighting hidden logical coupling."""
    root_path = Path(root).resolve()
    cfg = config or CoChangeConfig()
    if graph is None:
        graph, _ = build_polyglot_topology(
            root_path,
            extra_pruned_dirs=cfg.extra_pruned_dirs,
            sentinel_files=cfg.sentinel_files,
        )
    raw_commits, skipped_bulk = _collect_git_co_change_commits(root_path, cfg.days, cfg.max_files_per_commit)
    valid_nodes = set(graph.nodes())
    mapped_commits = [m for c in raw_commits if (m := _map_commit_to_nodes(c, valid_nodes))]
    pairs = _score_co_change_pairs(mapped_commits, graph, cfg)
    return {
        "window_days": cfg.days,
        "commits_analyzed": len(mapped_commits),
        "bulk_commits_skipped": skipped_bulk,
        "total_pairs": len(pairs),
        "hidden_pairs": sum(1 for p in pairs if not p["has_static_edge"]),
        "pairs": pairs[: cfg.limit],
    }
