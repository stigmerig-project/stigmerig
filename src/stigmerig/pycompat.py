"""Offline pure-stdlib Python >=3.10 AST compatibility checker."""

from __future__ import annotations

import ast
from pathlib import Path
import re
import time
from typing import Any, Dict, List

_MAX_VIOLATIONS = 20
_DENY_FAST_RE = re.compile(r"\b(?:tomllib|UTC|Self|ExceptionGroup|BaseExceptionGroup)\b")
_DENY_MODULES: frozenset[str] = frozenset({"tomllib"})
_DENY_ATTRS: frozenset[tuple[str, str]] = frozenset({("datetime", "UTC"), ("typing", "Self")})
_DENY_FROM: dict[str, frozenset[str]] = {"datetime": frozenset({"UTC"}), "typing": frozenset({"Self"})}
_DENY_NAMES: frozenset[str] = frozenset({"ExceptionGroup", "BaseExceptionGroup"})
_IMPORT_EXC_NAMES: frozenset[str] = frozenset({"ImportError", "ModuleNotFoundError"})


def _add_violation(out: List[Dict[str, Any]], rel: str, line: int, rule: str) -> None:
    if len(out) < _MAX_VIOLATIONS:
        out.append({"path": rel, "line": int(line), "rule": rule})


def _catches_import_error(node: ast.Try) -> bool:
    for handler in node.handlers:
        exc = handler.type
        if exc is None:
            return True
        if isinstance(exc, ast.Name) and exc.id in _IMPORT_EXC_NAMES:
            return True
        if isinstance(exc, ast.Tuple) and any(isinstance(e, ast.Name) and e.id in _IMPORT_EXC_NAMES for e in exc.elts):
            return True
    return False


def _collect_guarded_imports(tree: ast.AST) -> set[int]:
    guarded: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Try) and _catches_import_error(node):
            for stmt in node.body:
                if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                    guarded.add(id(stmt))
    return guarded


def _check_import_node(node: ast.AST, rel: str, out: List[Dict[str, Any]]) -> None:
    if isinstance(node, ast.Import):
        for alias in node.names:
            root = alias.name.split(".", 1)[0]
            if root in _DENY_MODULES:
                _add_violation(out, rel, node.lineno, root)
        return
    if not isinstance(node, ast.ImportFrom):
        return
    mod = (node.module or "").split(".", 1)[0]
    if mod in _DENY_MODULES:
        _add_violation(out, rel, node.lineno, mod)
    denied = _DENY_FROM.get(mod)
    if denied:
        for alias in node.names:
            if alias.name in denied:
                _add_violation(out, rel, node.lineno, f"{mod}.{alias.name}")


def _check_node(node: ast.AST, rel: str, guarded: set[int], out: List[Dict[str, Any]]) -> None:
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        if id(node) not in guarded:
            _check_import_node(node, rel, out)
    elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        pair = (node.value.id, node.attr)
        if pair in _DENY_ATTRS:
            _add_violation(out, rel, node.lineno, f"{pair[0]}.{pair[1]}")
    elif isinstance(node, ast.Name) and node.id in _DENY_NAMES:
        _add_violation(out, rel, node.lineno, node.id)


def _scan_file(path: Path, root: Path, out: List[Dict[str, Any]]) -> None:
    rel = path.relative_to(root).as_posix()
    try:
        src = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        _add_violation(out, rel, 1, "read_error")
        return
    try:
        tree = ast.parse(src, filename=rel, feature_version=(3, 10))
    except SyntaxError as exc:
        _add_violation(out, rel, exc.lineno or 1, "syntax_py310")
        return
    if not _DENY_FAST_RE.search(src):
        return
    guarded = _collect_guarded_imports(tree)
    for node in ast.walk(tree):
        _check_node(node, rel, guarded, out)
        if len(out) >= _MAX_VIOLATIONS:
            return


def check_python_compat(target: Path | str) -> Dict[str, Any]:
    """Scan Python files under target against Python 3.10 syntax and stdlib denylist."""
    t0 = time.perf_counter()
    root = Path(target)
    files = [root] if root.is_file() else sorted(root.rglob("*.py")) if root.is_dir() else []
    base = root.parent if root.is_file() else root
    violations: List[Dict[str, Any]] = []
    for path in files:
        if len(violations) >= _MAX_VIOLATIONS:
            break
        _scan_file(path, base, violations)
    return {
        "ok": not violations and bool(files),
        "files_checked": len(files),
        "violations": violations,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
