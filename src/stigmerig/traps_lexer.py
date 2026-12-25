"""Pure Layer-0 comment, string, and Rust #[cfg(test)] lexer/masker helpers."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

_RUST_CHAR_LITERAL_RE: re.Pattern[str] = re.compile(
    r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|.)|[^'\\\r\n])'"
)


def _is_rust_ident_char(ch: str) -> bool:
    return ch == "_" or ch.isalnum()


def _scan_rust_quoted_string(content: str, idx: int, n: int) -> int:
    while idx < n:
        ch = content[idx]
        if ch == "\\":
            idx += 2
        elif ch == '"':
            return idx + 1
        else:
            idx += 1
    return n


def _scan_rust_raw_string(content: str, idx: int, hashes: int, n: int) -> int:
    closing = '"' + ("#" * hashes)
    pos = content.find(closing, idx)
    if pos == -1:
        return n
    return pos + len(closing)


def _skip_rust_comment(content: str, idx: int, n: int) -> int:
    if idx + 1 >= n:
        return idx
    nxt = content[idx + 1]
    if nxt == "/":
        nl = content.find("\n", idx + 2)
        return n if nl == -1 else nl + 1
    if nxt != "*":
        return idx
    depth = 1
    j = idx + 2
    while j < n and depth > 0:
        pair = content[j : min(j + 2, n)]
        if pair == "/*":
            depth += 1
            j += 2
        elif pair == "*/":
            depth -= 1
            j += 2
        else:
            j += 1
    return j


def _skip_rust_raw_string_prefix(content: str, idx: int, n: int) -> Optional[int]:
    ch = content[idx]
    if ch == "r":
        prefix_len = 1
    elif ch in ("b", "c") and idx + 1 < n and content[idx + 1] == "r":
        prefix_len = 2
    else:
        return None
    j = idx + prefix_len
    hashes = 0
    while j < n and content[j] == "#":
        hashes += 1
        j += 1
    if j < n and content[j] == '"':
        return _scan_rust_raw_string(content, j + 1, hashes, n)
    return None


def _skip_rust_prefixed_literal(content: str, idx: int, n: int) -> int:
    raw_end = _skip_rust_raw_string_prefix(content, idx, n)
    if raw_end is not None:
        return raw_end
    ch = content[idx]
    if idx + 1 >= n or ch not in ("b", "c"):
        return idx
    nxt = content[idx + 1]
    if nxt == '"':
        return _scan_rust_quoted_string(content, idx + 2, n)
    if ch == "b" and nxt == "'":
        m = _RUST_CHAR_LITERAL_RE.match(content, idx + 1)
        return m.end() if m is not None else idx
    return idx


def _skip_rust_non_code_token(content: str, idx: int, n: int) -> int:
    """Advance past a Rust comment, string, raw/byte/C string, or char/byte literal."""
    ch = content[idx]
    if ch == "/":
        return _skip_rust_comment(content, idx, n)
    if ch == '"':
        return _scan_rust_quoted_string(content, idx + 1, n)
    if ch in ("r", "b", "c") and (idx == 0 or not _is_rust_ident_char(content[idx - 1])):
        return _skip_rust_prefixed_literal(content, idx, n)
    if ch == "'":
        m = _RUST_CHAR_LITERAL_RE.match(content, idx)
        if m is not None:
            return m.end()
    return idx


def _skip_rust_trivia(content: str, idx: int, n: int) -> int:
    while idx < n:
        if content[idx].isspace():
            idx += 1
            continue
        if content[idx] == "/" and idx + 1 < n and content[idx + 1] in ("/", "*"):
            nxt = _skip_rust_non_code_token(content, idx, n)
            if nxt > idx:
                idx = nxt
                continue
        break
    return idx


def _tokenize_rust_cfg_predicate(pred: str) -> List[Tuple[str, str]]:
    tokens: List[Tuple[str, str]] = []
    i = 0
    n = len(pred)
    while i < n:
        if pred[i].isspace():
            i += 1
            continue
        if pred[i] == "/" and i + 1 < n and pred[i + 1] in ("/", "*"):
            i = _skip_rust_non_code_token(pred, i, n)
            continue
        nxt = _skip_rust_non_code_token(pred, i, n)
        if nxt > i:
            tokens.append(("LIT", pred[i:nxt]))
            i = nxt
            continue
        ch = pred[i]
        if ch == "_" or ch.isalpha():
            j = i + 1
            while j < n and _is_rust_ident_char(pred[j]):
                j += 1
            tokens.append(("IDENT", pred[i:j]))
            i = j
            continue
        if ch in ("(", ")", ",", "="):
            tokens.append((ch, ch))
        else:
            tokens.append(("OTHER", ch))
        i += 1
    return tokens


def _skip_cfg_item_tail(tokens: Sequence[Tuple[str, str]], pos: int) -> int:
    depth = 0
    n = len(tokens)
    while pos < n:
        kind = tokens[pos][0]
        if kind == "(":
            depth += 1
        elif kind == ")":
            if depth == 0:
                return pos
            depth -= 1
        elif kind == "," and depth == 0:
            return pos
        pos += 1
    return pos


def _parse_cfg_paren_args(tokens: Sequence[Tuple[str, str]], pos: int, name: str) -> Tuple[bool, int]:
    n = len(tokens)
    pos += 1
    arg_results: List[bool] = []
    while pos < n and tokens[pos][0] != ")":
        arg_ok, pos = _parse_cfg_predicate_item(tokens, pos)
        arg_results.append(arg_ok)
        if pos < n and tokens[pos][0] == ",":
            pos += 1
        elif pos < n and tokens[pos][0] != ")":
            pos = _skip_cfg_item_tail(tokens, pos)
            if pos < n and tokens[pos][0] == ",":
                pos += 1
    if pos < n and tokens[pos][0] == ")":
        pos += 1
    if pos < n and tokens[pos][0] not in (",", ")"):
        return False, _skip_cfg_item_tail(tokens, pos)
    return (any(arg_results) if name == "all" else False), pos


def _parse_cfg_predicate_item(tokens: Sequence[Tuple[str, str]], pos: int) -> Tuple[bool, int]:
    n = len(tokens)
    if pos >= n or tokens[pos][0] != "IDENT":
        return False, _skip_cfg_item_tail(tokens, pos)
    name = tokens[pos][1]
    pos += 1
    if pos < n and tokens[pos][0] == "(":
        return _parse_cfg_paren_args(tokens, pos, name)
    if pos < n and tokens[pos][0] in ("=",):
        return False, _skip_cfg_item_tail(tokens, pos)
    if pos < n and tokens[pos][0] not in (",", ")"):
        return False, _skip_cfg_item_tail(tokens, pos)
    return name == "test", pos


def _cfg_predicate_targets_test(pred: str) -> bool:
    tokens = _tokenize_rust_cfg_predicate(pred)
    if not tokens:
        return False
    matched, pos = _parse_cfg_predicate_item(tokens, 0)
    return matched and pos == len(tokens)


def _scan_cfg_paren_end(content: str, pred_start: int, n: int) -> Optional[int]:
    """Scan balanced #[cfg(...)] parentheses, failing fast on invalid attribute delimiters."""
    j = pred_start
    paren_depth = 1
    while j < n and paren_depth > 0:
        nxt = _skip_rust_non_code_token(content, j, n)
        if nxt > j:
            j = nxt
            continue
        ch = content[j]
        if ch in ("#", "{", "}", ";", "[", "]"):
            return None
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
            if paren_depth == 0:
                return j
        j += 1
    return None


def _match_cfg_test_attribute(content: str, hash_idx: int, n: int) -> Optional[int]:
    j = _skip_rust_trivia(content, hash_idx + 1, n)
    if j >= n or content[j] != "[":
        return None
    j = _skip_rust_trivia(content, j + 1, n)
    if not content.startswith("cfg", j):
        return None
    ident_end = j + 3
    if ident_end < n and _is_rust_ident_char(content[ident_end]):
        return None
    j = _skip_rust_trivia(content, ident_end, n)
    if j >= n or content[j] != "(":
        return None

    pred_start = j + 1
    pred_end = _scan_cfg_paren_end(content, pred_start, n)
    if pred_end is None:
        return None
    j = _skip_rust_trivia(content, pred_end + 1, n)
    if j >= n or content[j] != "]" or not _cfg_predicate_targets_test(content[pred_start:pred_end]):
        return None
    return j + 1


def _find_rust_item_open_or_semi(content: str, idx: int, n: int) -> Tuple[str, int]:
    paren_depth = 0
    bracket_depth = 0
    while idx < n:
        nxt = _skip_rust_non_code_token(content, idx, n)
        if nxt > idx:
            idx = nxt
            continue
        ch = content[idx]
        if ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == "[":
            bracket_depth += 1
        elif ch == "]" and bracket_depth > 0:
            bracket_depth -= 1
        elif paren_depth == 0 and bracket_depth == 0:
            if ch == ";":
                return "semi", idx + 1
            if ch == "{":
                return "open", idx + 1
            if ch == "}":
                return "close", idx
        idx += 1
    return "eof", n


def _scan_balanced_braces(content: str, idx: int, n: int) -> int:
    brace_depth = 1
    while idx < n:
        nxt = _skip_rust_non_code_token(content, idx, n)
        if nxt > idx:
            idx = nxt
            continue
        ch = content[idx]
        if ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth -= 1
            if brace_depth == 0:
                return idx + 1
        idx += 1
    return n


def _find_rust_cfg_test_span_end(content: str, idx: int, n: int) -> Optional[int]:
    kind, pos = _find_rust_item_open_or_semi(content, idx, n)
    if kind in ("semi", "close"):
        return pos
    if kind == "open":
        return _scan_balanced_braces(content, pos, n)
    return None


def _mask_rust_cfg_test_blocks(content: str) -> str:
    """Replace #[cfg(test)] / #[cfg(all(..., test, ...))] spans with ASCII spaces, preserving newlines."""
    if "#" not in content or "cfg" not in content:
        return content

    last_bracket = content.rfind("]")
    if last_bracket == -1:
        return content

    n = len(content)
    chunks: List[str] = []
    last_emit = 0
    i = 0

    while i <= last_bracket:
        nxt = _skip_rust_non_code_token(content, i, n)
        if nxt > i:
            i = nxt
            continue

        if content[i] == "#":
            attr_end = _match_cfg_test_attribute(content, i, n)
            if attr_end is not None:
                span_end = _find_rust_cfg_test_span_end(content, attr_end, n)
                if span_end is not None:
                    if i > last_emit:
                        chunks.append(content[last_emit:i])
                    chunks.append(
                        "".join(ch if ch in ("\n", "\r") else " " for ch in content[i:span_end])
                    )
                    last_emit = span_end
                    i = span_end
                    continue
                i = attr_end
                continue

        i += 1

    if not chunks:
        return content
    if last_emit < n:
        chunks.append(content[last_emit:])
    return "".join(chunks)


def _is_rust_trap_mask_target(f_path: Optional[Path], target_globs: Sequence[str]) -> bool:
    """Return True if trap targets Rust source and excludes test directories."""
    is_rust = (f_path is not None and f_path.suffix.lower() == ".rs") or (
        f_path is None
        and any(str(g).strip().lower().endswith(".rs") for g in target_globs if not str(g).strip().startswith("!"))
    )
    if not is_rust:
        return False
    return any(
        str(g).strip().startswith("!") and ("test" in str(g).lower() or "bench" in str(g).lower())
        for g in target_globs
    )


_C_COMMENT_EXTS: frozenset[str] = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs"})
_HASH_COMMENT_EXTS: frozenset[str] = frozenset({".py"})
_C_COMMENT_OR_STRING_RE: re.Pattern[str] = re.compile(
    r'"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'"
    r"|`(?:\\.|[^`\\])*`"
    r"|//[^\n]*"
    r"|/\*[\s\S]*?\*/"
)
_PY_COMMENT_OR_STRING_RE: re.Pattern[str] = re.compile(
    r'[rRbBfFuU]{0,2}(?:"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\')|#[^\n]*'
)


def _supports_comment_masking(suffix: str) -> bool:
    s = suffix.lower()
    return s in _C_COMMENT_EXTS or s in _HASH_COMMENT_EXTS


def _mask_comment_match(match: re.Match[str], prefixes: Tuple[str, ...]) -> str:
    tok = match.group(0)
    if tok.startswith(prefixes):
        return re.sub(r"[^\n]", " ", tok)
    return tok


def _mask_code_comments(content: str, suffix: str) -> str:
    """Replace comments with spaces (preserving newlines and string literals) for supported languages."""
    s = suffix.lower()
    if s in _C_COMMENT_EXTS:
        if "//" not in content and "/*" not in content:
            return content
        return _C_COMMENT_OR_STRING_RE.sub(lambda m: _mask_comment_match(m, ("//", "/*")), content)
    if s in _HASH_COMMENT_EXTS:
        if "#" not in content:
            return content
        return _PY_COMMENT_OR_STRING_RE.sub(lambda m: _mask_comment_match(m, ("#",)), content)
    return content


def _build_masked_trap_text(
    content: str,
    f_path: Optional[Path],
    rust_cfg: bool,
    strip_comments: bool,
    view_cache: Dict[Tuple[bool, bool], Tuple[str, Optional[List[str]]]],
) -> str:
    """Compute and cache masked scan text for rust cfg(test) and/or comment-stripping."""
    base_entry = view_cache.get((rust_cfg, False))
    base_text = base_entry[0] if base_entry is not None else (_mask_rust_cfg_test_blocks(content) if rust_cfg else content)
    if base_entry is None:
        view_cache[(rust_cfg, False)] = (base_text, None)
    if strip_comments and f_path is not None:
        return _mask_code_comments(base_text, f_path.suffix)
    return base_text


def _select_trap_scan_view(
    content: str,
    lines: List[str],
    f_path: Optional[Path],
    trap: Mapping[str, Any],
    view_cache: Dict[Tuple[bool, bool], Tuple[str, Optional[List[str]]]],
) -> Tuple[str, Sequence[str]]:
    """Return possibly masked (scan_content, scan_lines) for a single trap without mutating line numbers."""
    raw_globs = trap.get("target_globs")
    rust_cfg = _is_rust_trap_mask_target(f_path, raw_globs if isinstance(raw_globs, list) else ())
    strip_comments = bool(trap.get("ignore_comments")) and f_path is not None and _supports_comment_masking(f_path.suffix)
    if not rust_cfg and not strip_comments:
        return content, lines

    key = (rust_cfg, strip_comments)
    cached = view_cache.get(key)
    if cached is None:
        text = _build_masked_trap_text(content, f_path, rust_cfg, strip_comments, view_cache)
        cached = (text, lines if text == content else None)
        view_cache[key] = cached

    scan_text, scan_lines = cached
    if str(trap.get("match_mode") or "line") != "multiline" and scan_lines is None:
        scan_lines = scan_text.splitlines()
        view_cache[key] = (scan_text, scan_lines)
    return scan_text, (scan_lines if scan_lines is not None else lines)
