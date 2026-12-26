//! Zero-I/O terminal sanitization (ANSI, `BiDi`, zero-width, tags, NUL) and sentinel marker redaction.

use crate::security::redact_sentinel_path;

const SENTINEL_MARKER_LOWER: &str = "do_not_read_unless_requested.md";

fn is_stripped_invisible(ch: char) -> bool {
    matches!(
        ch,
        '\0'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_ctrl_or_ws(ch: char) -> bool {
    matches!(ch, '\r' | '\n' | '\t' | '\x01'..='\x1F' | '\x7F'..='\u{009F}' | '\u{2028}' | '\u{2029}')
}

/// Consume a CSI sequence body (`0x30..=0x3F` params, `0x20..=0x2F` intermediates, optional `0x40..=0x7E` final).
/// Malformed or unterminated CSI sequences are discarded rather than emitted raw.
fn consume_csi(bytes: &[u8], start: usize) -> usize {
    let mut idx = start;
    while let Some(&b) = bytes.get(idx) {
        if (0x30..=0x3F).contains(&b) {
            idx += 1;
        } else {
            break;
        }
    }
    while let Some(&b) = bytes.get(idx) {
        if (0x20..=0x2F).contains(&b) {
            idx += 1;
        } else {
            break;
        }
    }
    if let Some(&b) = bytes.get(idx) {
        if (0x40..=0x7E).contains(&b) {
            return idx + 1;
        }
    }
    idx
}

/// Consume OSC/DCS/SOS/PM/APC string payload until BEL (OSC only), ST (`ESC \` or C1 `0x9C`), or EOF.
fn consume_string_escape(bytes: &[u8], start: usize, allow_bel: bool) -> usize {
    let mut idx = start;
    while let Some(&cur) = bytes.get(idx) {
        idx += 1;
        if allow_bel && cur == 0x07 {
            break;
        }
        if cur == 0x1B && bytes.get(idx) == Some(&b'\\') {
            idx += 1;
            break;
        }
        if cur == 0xC2 && bytes.get(idx) == Some(&0x9C) {
            idx += 1;
            break;
        }
    }
    idx
}

/// Consume a 2-byte or nF `ESC` sequence (`0x20..=0x2F` intermediates + optional `0x30..=0x7E` final).
fn consume_esc_other(bytes: &[u8], start: usize) -> usize {
    let mut idx = start;
    while let Some(&b) = bytes.get(idx) {
        if (0x20..=0x2F).contains(&b) {
            idx += 1;
        } else {
            break;
        }
    }
    if let Some(&b) = bytes.get(idx) {
        if (0x30..=0x7E).contains(&b) {
            return idx + 1;
        }
    }
    idx
}

fn try_consume_esc(bytes: &[u8], idx: usize) -> Option<usize> {
    if bytes.get(idx) != Some(&0x1B) {
        return None;
    }
    let Some(&next) = bytes.get(idx + 1) else {
        return Some(idx + 1);
    };
    let end = match next {
        b'[' => consume_csi(bytes, idx + 2),
        b']' => consume_string_escape(bytes, idx + 2, true),
        b'P' | b'X' | b'^' | b'_' => consume_string_escape(bytes, idx + 2, false),
        _ => consume_esc_other(bytes, idx + 1),
    };
    Some(end)
}

fn try_consume_c1(bytes: &[u8], idx: usize) -> Option<usize> {
    if bytes.get(idx) != Some(&0xC2) {
        return None;
    }
    let &second = bytes.get(idx + 1)?;
    let end = match second {
        0x9B => consume_csi(bytes, idx + 2),
        0x9D => consume_string_escape(bytes, idx + 2, true),
        0x90 | 0x98 | 0x9E | 0x9F => consume_string_escape(bytes, idx + 2, false),
        _ => return None,
    };
    Some(end)
}

fn strip_escape_sequences(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut idx = 0_usize;
    while idx < bytes.len() {
        if let Some(next_idx) = try_consume_esc(bytes, idx).or_else(|| try_consume_c1(bytes, idx)) {
            idx = next_idx;
            continue;
        }
        if let Some(ch) = input.get(idx..).and_then(|s| s.chars().next()) {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Strip ANSI/C1 escape sequences, `BiDi`, zero-width, Unicode tags, and NUL; collapse controls.
///
/// Mirrors `src/stigmerig/term_sanitize.py:sanitize_cowan_text`.
#[must_use]
pub fn sanitize_cowan_text(text: &str) -> String {
    let stripped = strip_escape_sequences(text);
    let mut out = String::with_capacity(stripped.len());
    let mut in_ctrl_run = false;
    for ch in stripped.chars() {
        if is_stripped_invisible(ch) {
            continue;
        }
        if is_ctrl_or_ws(ch) {
            if !in_ctrl_run {
                out.push(' ');
                in_ctrl_run = true;
            }
            continue;
        }
        in_ctrl_run = false;
        out.push(ch);
    }
    out.trim().to_string()
}

/// Redact `Restricted`, `Personal`, and `DO_NOT_READ_UNLESS_REQUESTED.md` paths case-insensitively.
#[must_use]
pub fn redact_sentinel_or_marker_path(path: &str) -> String {
    let base = redact_sentinel_path(path);
    if base == "[REDACTED_SENTINEL_PATH]" {
        return base;
    }
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    if norm.contains(SENTINEL_MARKER_LOWER) {
        "[REDACTED_SENTINEL_PATH]".to_string()
    } else {
        path.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_osc_csi_bidi_nul_and_controls() {
        let raw = "\x1b]0;evil\x07ok\x1b[31mred\x1b[0m\u{202E}txt\n\r\t\x00end";
        assert_eq!(sanitize_cowan_text(raw), "okredtxt end");
        assert_eq!(sanitize_cowan_text("a\x00b"), "ab");
    }

    #[test]
    fn strips_c1_csi_osc_and_unicode_separators() {
        let raw = "a\u{009B}1;32mb\u{2028}c\u{2066}d\u{2069}\u{061C}e\u{009D}title\u{009C}f";
        assert_eq!(sanitize_cowan_text(raw), "ab cdef");
    }

    #[test]
    fn strips_dcs_sos_pm_apc_2byte_esc_and_malformed_csi() {
        assert_eq!(sanitize_cowan_text("a\x1bPpayload\x1b\\b"), "ab");
        assert_eq!(sanitize_cowan_text("a\x1bXsos\x1b\\b"), "ab");
        assert_eq!(sanitize_cowan_text("a\x1b^pm\x1b\\b"), "ab");
        assert_eq!(sanitize_cowan_text("a\x1b_apc\x1b\\b"), "ab");
        assert_eq!(sanitize_cowan_text("a\x1b=b\x1b(Bc"), "abc");
        assert_eq!(sanitize_cowan_text("a\x1b[31;2"), "a");
        assert_eq!(sanitize_cowan_text("a\x1b"), "a");
    }

    #[test]
    fn strips_zero_width_and_unicode_tags() {
        let raw = "ok\u{200B}\u{200C}\u{200D}\u{FEFF}\u{E0001}\u{E0041}\u{E007F}!";
        assert_eq!(sanitize_cowan_text(raw), "ok!");
    }

    #[test]
    fn strips_c1_string_escapes() {
        let raw = "a\u{0090}dcs\u{009C}b\u{0098}sos\u{009C}c\u{009E}pm\u{009C}d\u{009F}apc\u{009C}e";
        assert_eq!(sanitize_cowan_text(raw), "abcde");
    }

    #[test]
    fn redacts_restricted_personal_and_marker_paths() {
        assert_eq!(
            redact_sentinel_or_marker_path("Restricted/notes.md"),
            "[REDACTED_SENTINEL_PATH]"
        );
        assert_eq!(
            redact_sentinel_or_marker_path("foo\\Personal\\file.txt"),
            "[REDACTED_SENTINEL_PATH]"
        );
        assert_eq!(
            redact_sentinel_or_marker_path("vault/do_not_read_unless_requested.md"),
            "[REDACTED_SENTINEL_PATH]"
        );
        assert_eq!(
            redact_sentinel_or_marker_path("Restricted"),
            "[REDACTED_SENTINEL_PATH]"
        );
        assert_eq!(
            redact_sentinel_or_marker_path("foo%252f..%252frestricted%252fsecret.md"),
            "[REDACTED_SENTINEL_PATH]"
        );
        assert_eq!(
            redact_sentinel_or_marker_path("src/stigmerig/safe.py"),
            "src/stigmerig/safe.py"
        );
    }
}
