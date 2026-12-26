//! Polyglot comment, string, and Rust `#[cfg(test)]` span masker.
//!
//! Mirrors `src/stigmerig/traps_lexer.py` while preserving byte offsets and newlines.

use std::path::Path;

/// Masked source view preserving byte offsets and newline positions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskedView {
    pub masked: String,
    pub language: &'static str,
}

fn detect_language(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("rs") => "rust",
        Some("py" | "pyi") => "python",
        Some("ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs") => "js",
        Some("go") => "go",
        _ => "text",
    }
}

fn is_ident_byte(b: u8) -> bool {
    b == b'_' || b.is_ascii_alphanumeric()
}

fn blank_preserve_newlines(slice: &[u8], out: &mut Vec<u8>) {
    for &b in slice {
        if b == b'\n' || b == b'\r' {
            out.push(b);
        } else {
            out.push(b' ');
        }
    }
}

fn scan_quoted(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' {
            i = i.saturating_add(2);
        } else if b == quote {
            return i + 1;
        } else {
            i += 1;
        }
    }
    bytes.len()
}

fn scan_triple_quoted(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if b == quote && bytes.get(i + 1) == Some(&quote) && bytes.get(i + 2) == Some(&quote) {
            return i + 3;
        }
        i += 1;
    }
    bytes.len()
}

fn scan_rust_raw_string(bytes: &[u8], start: usize, hashes: usize) -> usize {
    let mut i = start;
    while let Some(&b) = bytes.get(i) {
        if b == b'"' {
            let mut matched = 0_usize;
            while matched < hashes && bytes.get(i + 1 + matched) == Some(&b'#') {
                matched += 1;
            }
            if matched == hashes {
                return i + 1 + hashes;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn scan_rust_raw_prefix(bytes: &[u8], idx: usize) -> Option<usize> {
    let b = bytes.get(idx).copied()?;
    let prefix_len = if b == b'r' {
        1
    } else if (b == b'b' || b == b'c') && bytes.get(idx + 1) == Some(&b'r') {
        2
    } else {
        return None;
    };
    let mut j = idx + prefix_len;
    let mut hashes = 0_usize;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) == Some(&b'"') {
        Some(scan_rust_raw_string(bytes, j + 1, hashes))
    } else {
        None
    }
}

fn scan_c_block_comment(bytes: &[u8], start: usize, nested: bool) -> usize {
    let mut i = start;
    let mut depth = 1_usize;
    while i < bytes.len() && depth > 0 {
        if nested && bytes.get(i) == Some(&b'/') && bytes.get(i + 1) == Some(&b'*') {
            depth += 1;
            i += 2;
        } else if bytes.get(i) == Some(&b'*') && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn scan_line_comment(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while let Some(&b) = bytes.get(i) {
        if b == b'\n' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn skip_rust_slash(bytes: &[u8], idx: usize) -> Option<usize> {
    if bytes.get(idx + 1) == Some(&b'/') {
        return Some(scan_line_comment(bytes, idx + 2));
    }
    if bytes.get(idx + 1) == Some(&b'*') {
        return Some(scan_c_block_comment(bytes, idx + 2, true));
    }
    None
}

fn skip_rust_prefixed(bytes: &[u8], idx: usize, b: u8) -> Option<usize> {
    let prev_ident = idx > 0 && bytes.get(idx - 1).is_some_and(|p| is_ident_byte(*p));
    if prev_ident {
        return None;
    }
    if let Some(end) = scan_rust_raw_prefix(bytes, idx) {
        return Some(end);
    }
    let next = bytes.get(idx + 1).copied();
    if matches!(b, b'b' | b'c') && next == Some(b'"') {
        return Some(scan_quoted(bytes, idx + 2, b'"'));
    }
    if b == b'b' && next == Some(b'\'') {
        return Some(scan_char_literal(bytes, idx + 1).unwrap_or(idx));
    }
    None
}

fn skip_rust_non_code(bytes: &[u8], idx: usize) -> Option<usize> {
    match bytes.get(idx).copied()? {
        b'/' => skip_rust_slash(bytes, idx),
        b'"' => Some(scan_quoted(bytes, idx + 1, b'"')),
        b @ (b'r' | b'b' | b'c') => skip_rust_prefixed(bytes, idx, b),
        b'\'' => scan_char_literal(bytes, idx),
        _ => None,
    }
}

fn scan_char_literal(bytes: &[u8], idx: usize) -> Option<usize> {
    if bytes.get(idx) != Some(&b'\'') {
        return None;
    }
    let mut i = idx + 1;
    if bytes.get(i) == Some(&b'\\') {
        i += 1;
        while let Some(&b) = bytes.get(i) {
            if b == b'\'' {
                return Some(i + 1);
            }
            if b == b'\n' || i - idx > 12 {
                return None;
            }
            i += 1;
        }
        return None;
    }
    let nxt = bytes.get(i + 1).copied();
    if bytes.get(i).is_some_and(|&c| c != b'\n' && c != b'\r' && c != b'\'') && nxt == Some(b'\'') {
        return Some(i + 2);
    }
    None
}

fn skip_trivia(bytes: &[u8], mut idx: usize) -> usize {
    while let Some(&b) = bytes.get(idx) {
        if b.is_ascii_whitespace() {
            idx += 1;
            continue;
        }
        if b == b'/' && matches!(bytes.get(idx + 1), Some(b'/' | b'*')) {
            if let Some(end) = skip_rust_non_code(bytes, idx) {
                idx = end;
                continue;
            }
        }
        break;
    }
    idx
}

fn predicate_targets_test(pred: &str) -> bool {
    let trimmed = pred.trim();
    if trimmed == "test" {
        return true;
    }
    if let Some(inner) = trimmed.strip_prefix("all(").and_then(|s| s.strip_suffix(')')) {
        return inner.split(',').any(|part| part.trim() == "test");
    }
    false
}

fn scan_cfg_pred_close(bytes: &[u8], pred_start: usize) -> Option<usize> {
    let mut depth = 1_usize;
    let mut k = pred_start;
    while k < bytes.len() && depth > 0 {
        if let Some(end) = skip_rust_non_code(bytes, k) {
            k = end;
            continue;
        }
        match bytes.get(k).copied() {
            Some(b'(') => depth += 1,
            Some(b')') => {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
            Some(b'#' | b'{' | b'}' | b';' | b'[' | b']') => return None,
            _ => {}
        }
        k += 1;
    }
    None
}

fn match_cfg_test_attr(bytes: &[u8], hash_idx: usize) -> Option<usize> {
    let mut j = skip_trivia(bytes, hash_idx + 1);
    if bytes.get(j) != Some(&b'[') {
        return None;
    }
    j = skip_trivia(bytes, j + 1);
    if bytes.get(j..j + 3) != Some(b"cfg") || bytes.get(j + 3).is_some_and(|&c| is_ident_byte(c)) {
        return None;
    }
    j = skip_trivia(bytes, j + 3);
    if bytes.get(j) != Some(&b'(') {
        return None;
    }
    let pred_end = scan_cfg_pred_close(bytes, j + 1)?;
    let pred = std::str::from_utf8(bytes.get(j + 1..pred_end)?).ok()?;
    if !predicate_targets_test(pred) {
        return None;
    }
    let close = skip_trivia(bytes, pred_end + 1);
    (bytes.get(close) == Some(&b']')).then_some(close + 1)
}

fn classify_rust_delim(b: u8, paren: &mut usize, bracket: &mut usize) -> Option<bool> {
    match b {
        b'(' => *paren += 1,
        b')' => *paren = paren.saturating_sub(1),
        b'[' => *bracket += 1,
        b']' => *bracket = bracket.saturating_sub(1),
        b';' | b'}' | b'{' if *paren == 0 && *bracket == 0 => return Some(true),
        _ => {}
    }
    None
}

fn find_rust_item_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut paren = 0_usize;
    let mut bracket = 0_usize;
    while let Some(&b) = bytes.get(i) {
        if let Some(end) = skip_rust_non_code(bytes, i) {
            i = end;
            continue;
        }
        if classify_rust_delim(b, &mut paren, &mut bracket).is_some() {
            return Some(match b {
                b';' => i + 1,
                b'{' => scan_balanced_braces(bytes, i + 1),
                _ => i,
            });
        }
        i += 1;
    }
    None
}

fn scan_balanced_braces(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    let mut depth = 1_usize;
    while i < bytes.len() && depth > 0 {
        if let Some(end) = skip_rust_non_code(bytes, i) {
            i = end;
            continue;
        }
        match bytes.get(i).copied() {
            Some(b'{') => depth += 1,
            Some(b'}') => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    i
}

/// Replace Rust `#[cfg(test)]` / `#[cfg(all(..., test, ...))]` items with spaces preserving newlines.
#[must_use]
pub fn mask_rust_cfg_test_blocks(content: &str) -> String {
    if !content.contains('#') || !content.contains("cfg") {
        return content.to_string();
    }
    let bytes = content.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        if let Some(end) = skip_rust_non_code(bytes, i) {
            if let Some(slice) = bytes.get(i..end) {
                out.extend_from_slice(slice);
            }
            i = end;
            continue;
        }
        if bytes.get(i) == Some(&b'#') {
            if let Some(attr_end) = match_cfg_test_attr(bytes, i) {
                if let Some(span_end) = find_rust_item_end(bytes, attr_end) {
                    if let Some(slice) = bytes.get(i..span_end) {
                        blank_preserve_newlines(slice, &mut out);
                    }
                    i = span_end;
                    continue;
                }
            }
        }
        if let Some(&b) = bytes.get(i) {
            out.push(b);
        }
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| content.to_string())
}

fn mask_rust_comments_and_strings(content: &str) -> String {
    let bytes = content.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while i < bytes.len() {
        if let Some(end) = skip_rust_non_code(bytes, i) {
            if let Some(slice) = bytes.get(i..end) {
                blank_preserve_newlines(slice, &mut out);
            }
            i = end;
            continue;
        }
        if let Some(&b) = bytes.get(i) {
            out.push(b);
        }
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| content.to_string())
}

fn mask_c_like(content: &str, allow_backtick_escape: bool) -> String {
    let bytes = content.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while let Some(&b) = bytes.get(i) {
        let end = if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            Some(scan_line_comment(bytes, i + 2))
        } else if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            Some(scan_c_block_comment(bytes, i + 2, false))
        } else if b == b'"' || b == b'\'' {
            Some(scan_quoted(bytes, i + 1, b))
        } else if b == b'`' {
            Some(if allow_backtick_escape {
                scan_quoted(bytes, i + 1, b'`')
            } else {
                bytes
                    .get(i + 1..)
                    .and_then(|rest| rest.iter().position(|&c| c == b'`'))
                    .map_or(bytes.len(), |off| i + 1 + off + 1)
            })
        } else {
            None
        };
        if let Some(stop) = end {
            if let Some(slice) = bytes.get(i..stop) {
                blank_preserve_newlines(slice, &mut out);
            }
            i = stop;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| content.to_string())
}

fn scan_py_string(bytes: &[u8], start: usize) -> Option<usize> {
    let q = bytes.get(start).copied()?;
    if q != b'"' && q != b'\'' {
        return None;
    }
    if bytes.get(start + 1) == Some(&q) && bytes.get(start + 2) == Some(&q) {
        return Some(scan_triple_quoted(bytes, start + 3, q));
    }
    Some(scan_quoted(bytes, start + 1, q))
}

fn mask_python(content: &str) -> String {
    let bytes = content.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'#' {
            let stop = scan_line_comment(bytes, i + 1);
            if let Some(slice) = bytes.get(i..stop) {
                blank_preserve_newlines(slice, &mut out);
            }
            i = stop;
            continue;
        }
        let prev_ident = i > 0 && bytes.get(i - 1).is_some_and(|p| is_ident_byte(*p));
        let str_end = if matches!(b, b'"' | b'\'') {
            scan_py_string(bytes, i)
        } else if !prev_ident && matches!(b.to_ascii_lowercase(), b'r' | b'b' | b'f' | b'u') {
            if bytes.get(i + 1).is_some_and(|c| matches!(c.to_ascii_lowercase(), b'r' | b'b' | b'f' | b'u')) {
                scan_py_string(bytes, i + 2).or_else(|| scan_py_string(bytes, i + 1))
            } else {
                scan_py_string(bytes, i + 1)
            }
        } else {
            None
        };
        if let Some(stop) = str_end {
            if let Some(slice) = bytes.get(i..stop) {
                blank_preserve_newlines(slice, &mut out);
            }
            i = stop;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| content.to_string())
}

/// Mask comments, string literals, and Rust `#[cfg(test)]` blocks while keeping offsets.
#[must_use]
pub fn mask_source(path: &Path, content: &str) -> MaskedView {
    let language = detect_language(path);
    let masked = match language {
        "rust" => {
            let no_cfg = mask_rust_cfg_test_blocks(content);
            mask_rust_comments_and_strings(&no_cfg)
        }
        "python" => mask_python(content),
        "js" => mask_c_like(content, true),
        "go" => mask_c_like(content, false),
        _ => content.to_string(),
    };
    MaskedView { masked, language }
}

/// Mask only comments (and Rust `#[cfg(test)]` when `rust_cfg` is true), preserving string literals.
#[must_use]
pub fn mask_comments_only(path: &Path, content: &str, rust_cfg: bool) -> String {
    let base = if rust_cfg && detect_language(path) == "rust" {
        mask_rust_cfg_test_blocks(content)
    } else {
        content.to_string()
    };
    match detect_language(path) {
        "rust" | "js" | "go" => mask_comments_keep_strings_c(&base),
        "python" => mask_comments_keep_strings_py(&base),
        _ => base,
    }
}

fn mask_comments_keep_strings_c(content: &str) -> String {
    let bytes = content.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let stop = scan_line_comment(bytes, i + 2);
            if let Some(slice) = bytes.get(i..stop) {
                blank_preserve_newlines(slice, &mut out);
            }
            i = stop;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let stop = scan_c_block_comment(bytes, i + 2, false);
            if let Some(slice) = bytes.get(i..stop) {
                blank_preserve_newlines(slice, &mut out);
            }
            i = stop;
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            let stop = scan_quoted(bytes, i + 1, b);
            if let Some(slice) = bytes.get(i..stop) {
                out.extend_from_slice(slice);
            }
            i = stop;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| content.to_string())
}

fn mask_comments_keep_strings_py(content: &str) -> String {
    let bytes = content.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0_usize;
    while let Some(&b) = bytes.get(i) {
        if b == b'#' {
            let stop = scan_line_comment(bytes, i + 1);
            if let Some(slice) = bytes.get(i..stop) {
                blank_preserve_newlines(slice, &mut out);
            }
            i = stop;
            continue;
        }
        if let Some(stop) = scan_py_string(bytes, i) {
            if let Some(slice) = bytes.get(i..stop) {
                out.extend_from_slice(slice);
            }
            i = stop;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| content.to_string())
}
