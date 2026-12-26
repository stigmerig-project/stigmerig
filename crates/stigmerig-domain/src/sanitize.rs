//! Zero-I/O terminal sanitization (ANSI, `BiDi`, controls) and sentinel marker redaction.

use crate::security::redact_sentinel_path;

const SENTINEL_MARKER_LOWER: &str = "do_not_read_unless_requested.md";

fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn is_ctrl_or_ws(ch: char) -> bool {
    matches!(ch, '\r' | '\n' | '\t' | '\x00'..='\x1F' | '\x7F'..='\u{009F}' | '\u{2028}' | '\u{2029}')
}

fn strip_osc(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut idx = 0_usize;
    while let Some(&b) = bytes.get(idx) {
        if b == 0x1B && bytes.get(idx + 1) == Some(&b']') {
            idx += 2;
            while let Some(&cur) = bytes.get(idx) {
                idx += 1;
                if cur == 0x07 {
                    break;
                }
                if cur == 0x1B && bytes.get(idx) == Some(&b'\\') {
                    idx += 1;
                    break;
                }
            }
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
    start
}

fn strip_csi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut idx = 0_usize;
    while idx < bytes.len() {
        let Some(b) = bytes.get(idx).copied() else {
            break;
        };
        if b == 0x1B && bytes.get(idx + 1) == Some(&b'[') {
            idx = consume_csi(bytes, idx + 2);
            continue;
        }
        if b == 0xC2 && bytes.get(idx + 1) == Some(&0x9B) {
            idx = consume_csi(bytes, idx + 2);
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

/// Strip ANSI OSC/CSI sequences, `BiDi` overrides, and collapse control/newline chars to spaces.
///
/// Mirrors `src/stigmerig/term_sanitize.py:sanitize_cowan_text`.
#[must_use]
pub fn sanitize_cowan_text(text: &str) -> String {
    let no_osc = strip_osc(text);
    let no_csi = strip_csi(&no_osc);
    let mut out = String::with_capacity(no_csi.len());
    let mut in_ctrl_run = false;
    for ch in no_csi.chars() {
        if is_bidi_override(ch) {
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

/// Redact `Restricted/`, `Personal/`, and `DO_NOT_READ_UNLESS_REQUESTED.md` paths case-insensitively.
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
    fn strips_osc_csi_bidi_and_controls() {
        let raw = "\x1b]0;evil\x07ok\x1b[31mred\x1b[0m\u{202E}txt\n\r\t\x00end";
        assert_eq!(sanitize_cowan_text(raw), "okredtxt end");
    }

    #[test]
    fn strips_c1_csi_and_unicode_separators() {
        let raw = "a\u{009B}1;32mb\u{2028}c\u{2066}d\u{2069}\u{061C}e";
        assert_eq!(sanitize_cowan_text(raw), "ab cde");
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
            redact_sentinel_or_marker_path("src/stigmerig/safe.py"),
            "src/stigmerig/safe.py"
        );
    }
}
