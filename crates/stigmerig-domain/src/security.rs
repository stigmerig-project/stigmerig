//! Zeroization, constant-time comparison, anti-self-approval, and sentinel path redaction.

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Ephemeral secret buffer wiped on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EphemeralSecret {
    bytes: Vec<u8>,
}

impl EphemeralSecret {
    /// Wrap sensitive bytes so memory is zeroed when dropped.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Borrow the underlying secret bytes for constant-time checks.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Compare two secrets in constant time.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.bytes.len() == other.bytes.len() && bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

/// Constant-time comparison of two ASCII hex digests or tokens.
#[must_use]
pub fn constant_time_eq_hex(lhs: &str, rhs: &str) -> bool {
    let a = lhs.to_ascii_lowercase();
    let b = rhs.to_ascii_lowercase();
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Split normalized actor identity into `(prefix, leaf)` matching `db_helpers.py:_split_actor_prefix_leaf`.
fn split_actor_prefix_leaf(ident: &str) -> (String, String) {
    let cleaned = ident.trim().trim_start_matches('@').to_ascii_lowercase();
    let before_host = cleaned.split('@').next().unwrap_or("");
    let parts: Vec<&str> = before_host
        .split(['/', ':'])
        .filter(|part| !part.is_empty())
        .collect();
    if let Some((leaf, prefix)) = parts.split_last() {
        (prefix.join("/"), (*leaf).to_string())
    } else {
        (String::new(), String::new())
    }
}

/// Extract normalized leaf principal matching `db_helpers.py:_extract_agent_principal`.
#[must_use]
pub fn extract_agent_principal(ident: &str) -> String {
    split_actor_prefix_leaf(ident).1
}

/// Check composite anti-self-approval (`seat/agent`, `agent@host`, `role:agent`).
#[must_use]
pub fn is_self_approval(actor: &str, verifier: &str) -> bool {
    let actor_s = actor.trim();
    let verifier_s = verifier.trim();
    if actor_s.is_empty() || verifier_s.is_empty() {
        return false;
    }
    if actor_s.eq_ignore_ascii_case(verifier_s) {
        return true;
    }
    let (pref_a, leaf_a) = split_actor_prefix_leaf(actor_s);
    let (pref_v, leaf_v) = split_actor_prefix_leaf(verifier_s);
    if leaf_a.is_empty() || leaf_a != leaf_v {
        return false;
    }
    if leaf_a.chars().all(|c| c.is_ascii_digit())
        && !pref_a.is_empty()
        && !pref_v.is_empty()
        && pref_a != pref_v
    {
        return false;
    }
    true
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0_usize;
    while let Some(&b) = bytes.get(idx) {
        if b == b'%' {
            if let (Some(&hi), Some(&lo)) = (bytes.get(idx + 1), bytes.get(idx + 2)) {
                if let (Some(h), Some(l)) = (hex_nibble(hi), hex_nibble(lo)) {
                    out.push((h << 4) | l);
                    idx += 3;
                    continue;
                }
            }
        }
        out.push(b);
        idx += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn trim_trailing_dots(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed == "." || trimmed == ".." {
        trimmed
    } else {
        trimmed.trim_end_matches('.')
    }
}

fn has_sensitive_segment(norm_path: &str) -> bool {
    let lower = norm_path.to_ascii_lowercase();
    for raw_seg in lower.replace(['\\', '\0'], "/").split('/') {
        let seg = trim_trailing_dots(raw_seg);
        if matches!(seg, "restricted" | "personal" | "do_not_read_unless_requested.md") {
            return true;
        }
    }
    false
}

/// Redact sensitive path segments matching personal or restricted sentinels.
///
/// Applies bounded 2-pass percent-decoding to catch `%2f`, `%252f`, `%5c`, bare names, and `..` traversal.
#[must_use]
pub fn redact_sentinel_path(path: &str) -> String {
    if has_sensitive_segment(path) {
        return "[REDACTED_SENTINEL_PATH]".to_string();
    }
    let pass1 = percent_decode_once(path);
    if has_sensitive_segment(&pass1) {
        return "[REDACTED_SENTINEL_PATH]".to_string();
    }
    let pass2 = percent_decode_once(&pass1);
    if has_sensitive_segment(&pass2) {
        "[REDACTED_SENTINEL_PATH]".to_string()
    } else {
        path.to_string()
    }
}

/// Classification outcome for a pre-tool hook path or shell command check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedMatch {
    pub code: &'static str,
    pub reason: &'static str,
    pub is_sentinel: bool,
}

/// Apply bounded fixed-point percent decoding (default callers pass `max_rounds = 8`).
#[must_use]
pub fn decode_percent_fixed_point(input: &str, max_rounds: usize) -> String {
    let mut cur = input.to_string();
    for _ in 0..max_rounds {
        let next = percent_decode_once(&cur);
        if next == cur {
            break;
        }
        cur = next;
    }
    cur
}

fn fold_separators(path: &str) -> String {
    path.replace('\\', "/")
}

fn has_ntfs_ads(folded: &str) -> bool {
    let rest = match folded.as_bytes() {
        [drive, b':', tail @ ..] if drive.is_ascii_alphabetic() => tail,
        all => all,
    };
    rest.contains(&b':')
}

fn is_unit_tester(agent: &str) -> bool {
    extract_agent_principal(agent) == "unit_tester"
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p_bytes = pattern.as_bytes();
    let t_bytes = text.as_bytes();
    let (mut pi, mut ti) = (0_usize, 0_usize);
    let (mut star_p, mut star_t) = (None::<usize>, 0_usize);
    while let Some(&tb) = t_bytes.get(ti) {
        if let Some(&pb) = p_bytes.get(pi) {
            if pb == b'?' || pb == tb {
                pi += 1;
                ti += 1;
                continue;
            }
            if pb == b'*' {
                star_p = Some(pi);
                star_t = ti;
                pi += 1;
                continue;
            }
        }
        if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while p_bytes.get(pi) == Some(&b'*') {
        pi += 1;
    }
    pi == p_bytes.len()
}

fn matches_any_glob(norm: &str, globs: &[String]) -> bool {
    globs.iter().any(|g| {
        let pat = fold_separators(g).to_lowercase();
        let trimmed = pat.trim_start_matches("./");
        glob_match(trimmed, norm)
    })
}

fn check_structural_prefix(folded: &str) -> Option<ProtectedMatch> {
    if folded.starts_with("//?/") || folded.starts_with("//./") {
        return Some(ProtectedMatch {
            code: "HOOK_EXTENDED_PREFIX",
            reason: "extended-length path prefix is blocked",
            is_sentinel: false,
        });
    }
    if folded.starts_with("//") {
        return Some(ProtectedMatch {
            code: "HOOK_UNC_PATH",
            reason: "UNC network path is blocked",
            is_sentinel: false,
        });
    }
    if has_ntfs_ads(folded) {
        return Some(ProtectedMatch {
            code: "HOOK_NTFS_ADS",
            reason: "NTFS alternate data stream path is blocked",
            is_sentinel: false,
        });
    }
    None
}

fn is_hook_config_path(segs: &[&str]) -> bool {
    for pair in segs.windows(2) {
        if let [dir, file] = pair {
            if *dir == ".claude"
                && file.starts_with("settings")
                && std::path::Path::new(file)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                return true;
            }
            if *dir == ".cursor" && *file == "hooks.json" {
                return true;
            }
            if *dir == ".agents" && file.starts_with("hooks") {
                return true;
            }
        }
    }
    false
}

fn is_test_lock_path(segs: &[&str]) -> bool {
    if segs.first().copied() == Some("tests") {
        return true;
    }
    segs.windows(3)
        .any(|w| matches!(w, ["crates", _, "tests"]))
}

/// Classified hook tool category using case-insensitive matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookToolKind {
    Write,
    Read,
    Shell,
    Unknown,
}

/// Classify an agent hook tool name case-insensitively.
#[must_use]
pub fn classify_hook_tool_kind(name: &str) -> HookToolKind {
    match name.trim().to_ascii_lowercase().as_str() {
        "edit"
        | "write"
        | "multiedit"
        | "notebookedit"
        | "edit_file"
        | "write_file"
        | "write_to_file"
        | "replace_file_content"
        | "strreplace"
        | "applypatch" => HookToolKind::Write,
        "read" | "read_file" | "view_file" | "view_file_outline" | "view_code_item" | "cat" => {
            HookToolKind::Read
        }
        "bash" | "shell" | "run_command" | "terminal" | "execute_command" => HookToolKind::Shell,
        _ => HookToolKind::Unknown,
    }
}

fn normalize_segments(lower_folded: &str) -> Vec<&str> {
    lower_folded
        .split('/')
        .map(trim_trailing_dots)
        .filter(|s| !s.is_empty() && *s != ".")
        .collect()
}

fn check_protected_segments(
    segs: &[&str],
    norm: &str,
    enforce_test_lock: bool,
    agent: &str,
    exclude_globs: &[String],
    extra_globs: &[String],
) -> Option<ProtectedMatch> {
    if segs.contains(&".stigmerig")
        || matches!(segs.last().copied(), Some("policy.lock.json" | "traps.json"))
        || matches!(segs, ["rig.json"])
    {
        return Some(ProtectedMatch {
            code: "HOOK_RIG_PROTECTED",
            reason: "StigmeRig control state and immutable configs are protected",
            is_sentinel: false,
        });
    }
    if is_hook_config_path(segs) {
        return Some(ProtectedMatch {
            code: "HOOK_CONFIG_PROTECTED",
            reason: "installed agent hook configuration is protected",
            is_sentinel: false,
        });
    }
    if matches_any_glob(norm, extra_globs) {
        return Some(ProtectedMatch {
            code: "HOOK_CUSTOM_PROTECTED",
            reason: "path matches protected glob policy in rig.json",
            is_sentinel: false,
        });
    }
    if enforce_test_lock
        && !is_unit_tester(agent)
        && is_test_lock_path(segs)
        && !matches_any_glob(norm, exclude_globs)
    {
        return Some(ProtectedMatch {
            code: "HOOK_TEST_LOCK",
            reason: "test suite is locked; only unit_tester may modify tests",
            is_sentinel: false,
        });
    }
    None
}

/// Classify a candidate path against sentinel, structural, rig, hook-config, and test-lock rules.
#[must_use]
pub fn classify_protected_path(
    raw_path: &str,
    enforce_test_lock: bool,
    agent: &str,
    exclude_globs: &[String],
    extra_globs: &[String],
) -> Option<ProtectedMatch> {
    let decoded = decode_percent_fixed_point(raw_path, 8);
    if raw_path.contains('\0') || decoded.contains('\0') {
        return Some(ProtectedMatch {
            code: "HOOK_NUL_BYTE",
            reason: "path contains NUL byte",
            is_sentinel: false,
        });
    }
    let raw_folded = fold_separators(raw_path);
    let dec_folded = fold_separators(&decoded);
    if let Some(hit) = check_structural_prefix(&raw_folded)
        .or_else(|| check_structural_prefix(&dec_folded))
    {
        return Some(hit);
    }
    let lower = dec_folded.to_lowercase();
    let segs = normalize_segments(&lower);
    if segs
        .iter()
        .any(|s| matches!(*s, "restricted" | "personal" | "do_not_read_unless_requested.md"))
    {
        return Some(ProtectedMatch {
            code: "HOOK_SENTINEL_PATH",
            reason: "[REDACTED_SENTINEL_PATH]",
            is_sentinel: true,
        });
    }
    if segs.contains(&"..") {
        return Some(ProtectedMatch {
            code: "HOOK_PATH_TRAVERSAL",
            reason: "path traversal ('..') segment is blocked",
            is_sentinel: false,
        });
    }
    let norm = segs.join("/");
    check_protected_segments(&segs, &norm, enforce_test_lock, agent, exclude_globs, extra_globs)
}

/// Boolean convenience wrapper around [`classify_protected_path`].
#[must_use]
pub fn is_protected_hook_path(
    raw_path: &str,
    enforce_test_lock: bool,
    agent: &str,
    exclude_globs: &[String],
) -> bool {
    classify_protected_path(raw_path, enforce_test_lock, agent, exclude_globs, &[]).is_some()
}

fn shell_has_mutation(command: &str) -> bool {
    if command.contains('>') {
        return true;
    }
    let mut saw_sed = false;
    for tok in command.split(|c: char| c.is_whitespace() || matches!(c, '|' | ';' | '&' | '(' | ')')) {
        let lower = tok.to_ascii_lowercase();
        if matches!(lower.as_str(), "tee" | "mv" | "cp" | "rm") {
            return true;
        }
        if lower == "sed" {
            saw_sed = true;
        } else if saw_sed && (lower.starts_with("-i") || lower == "--in-place") {
            return true;
        }
    }
    false
}

/// Classify a read-tool path against NUL, structural prefix, traversal, and sentinel rules.
#[must_use]
pub fn classify_read_path(raw_path: &str) -> Option<ProtectedMatch> {
    let decoded = decode_percent_fixed_point(raw_path, 8);
    if raw_path.contains('\0') || decoded.contains('\0') {
        return Some(ProtectedMatch {
            code: "HOOK_NUL_BYTE",
            reason: "path contains NUL byte",
            is_sentinel: false,
        });
    }
    let raw_folded = fold_separators(raw_path);
    let dec_folded = fold_separators(&decoded);
    if let Some(hit) = check_structural_prefix(&raw_folded)
        .or_else(|| check_structural_prefix(&dec_folded))
    {
        return Some(hit);
    }
    let lower = dec_folded.to_lowercase();
    let segs = normalize_segments(&lower);
    if segs
        .iter()
        .any(|s| matches!(*s, "restricted" | "personal" | "do_not_read_unless_requested.md"))
    {
        return Some(ProtectedMatch {
            code: "HOOK_SENTINEL_PATH",
            reason: "[REDACTED_SENTINEL_PATH]",
            is_sentinel: true,
        });
    }
    if segs.contains(&"..") {
        return Some(ProtectedMatch {
            code: "HOOK_PATH_TRAVERSAL",
            reason: "path traversal ('..') segment is blocked",
            is_sentinel: false,
        });
    }
    None
}

fn strip_quotes(tok: &str) -> &str {
    tok.trim_matches(|c| c == '"' || c == '\'')
}

fn is_catastrophic_rm_target(target: &str) -> bool {
    let folded = fold_separators(strip_quotes(target)).to_ascii_lowercase();
    matches!(folded.as_str(), "/" | "/*" | "~" | "~/" | "$home" | "${home}" | "c:/" | "c:/*")
}

fn segment_is_catastrophic_rm(tokens: &[&str]) -> bool {
    let Some(first) = tokens.first().map(|t| strip_quotes(t).to_ascii_lowercase()) else {
        return false;
    };
    if first != "rm" {
        return false;
    }
    let (mut has_r, mut has_f) = (false, false);
    for &raw in tokens.iter().skip(1) {
        let tok = strip_quotes(raw);
        if tok.starts_with("--") {
            let low = tok.to_ascii_lowercase();
            has_r |= low == "--recursive";
            has_f |= low == "--force";
        } else if tok.starts_with('-') && tok.len() > 1 {
            let low = tok.to_ascii_lowercase();
            has_r |= low.contains('r');
            has_f |= low.contains('f');
        } else if has_r && has_f && is_catastrophic_rm_target(tok) {
            return true;
        }
    }
    false
}

fn segment_is_force_push(tokens: &[&str]) -> bool {
    let is_git_push = tokens
        .first()
        .is_some_and(|t| strip_quotes(t).eq_ignore_ascii_case("git"))
        && tokens
            .get(1)
            .is_some_and(|t| strip_quotes(t).eq_ignore_ascii_case("push"));
    if !is_git_push {
        return false;
    }
    tokens.iter().skip(2).any(|raw| {
        let tok = strip_quotes(raw);
        tok == "-f" || tok == "--force" || tok.starts_with("--force-with-lease")
    })
}

fn classify_catastrophic_shell(decoded: &str) -> Option<ProtectedMatch> {
    let normalized = decoded.replace("&&", ";").replace("||", ";").replace(['|', '\n'], ";");
    for seg in normalized.split(';') {
        let tokens: Vec<&str> = seg.split_whitespace().collect();
        if segment_is_catastrophic_rm(&tokens) {
            return Some(ProtectedMatch {
                code: "HOOK_DESTRUCTIVE_SHELL",
                reason: "destructive recursive rm targeting root/home is blocked",
                is_sentinel: false,
            });
        }
        if segment_is_force_push(&tokens) {
            return Some(ProtectedMatch {
                code: "HOOK_DESTRUCTIVE_SHELL",
                reason: "force git push is blocked by pre-tool guard",
                is_sentinel: false,
            });
        }
    }
    None
}

/// Check whether a shell command contains NUL bytes, catastrophic ops, or mutates protected paths.
#[must_use]
pub fn classify_shell_command(
    command: &str,
    enforce_test_lock: bool,
    agent: &str,
    exclude_globs: &[String],
    extra_globs: &[String],
) -> Option<ProtectedMatch> {
    let decoded = decode_percent_fixed_point(command, 8);
    if command.contains('\0') || decoded.contains('\0') {
        return Some(ProtectedMatch {
            code: "HOOK_NUL_BYTE",
            reason: "shell command contains NUL byte",
            is_sentinel: false,
        });
    }
    if let Some(hit) = classify_catastrophic_shell(&decoded) {
        return Some(hit);
    }
    if !shell_has_mutation(&decoded) {
        return None;
    }
    for raw_tok in decoded.split(|c: char| {
        c.is_whitespace()
            || matches!(c, '\'' | '"' | ';' | '|' | '&' | '>' | '<' | '(' | ')' | ',' | '=')
    }) {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some(hit) =
            classify_protected_path(tok, enforce_test_lock, agent, exclude_globs, extra_globs)
        {
            return Some(hit);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_bare_percent_encoded_and_traversal_sentinels() {
        for case in [
            "Restricted",
            "personal",
            "./Restricted",
            "foo/../restricted",
            "restricted/../safe.py",
            "foo%2fRestricted%2fsecret.md",
            "foo%252fPersonal%252fnotes.txt",
            "a%255c..%255crestricted%255cx",
            "vault/DO_NOT_READ_UNLESS_REQUESTED.md",
            "vault%252fdo_not_read_unless_requested.md",
            "Restricted./secret.md",
        ] {
            assert_eq!(redact_sentinel_path(case), "[REDACTED_SENTINEL_PATH]", "case={case}");
        }
        assert_eq!(redact_sentinel_path("src/stigmerig/safe.py"), "src/stigmerig/safe.py");
        assert_eq!(redact_sentinel_path("docs/personalization.md"), "docs/personalization.md");
    }

    #[test]
    fn self_approval_allows_distinct_numeric_slot_prefixes() {
        assert!(!is_self_approval("b/1", "v/1"));
        assert!(!is_self_approval("builder/1", "verifier/1"));
        assert!(is_self_approval("builder/1", "1"));
        assert!(is_self_approval("builder/1", "builder/1@host"));
        assert!(is_self_approval("seat-1/coder-a", "coder-a@host"));
        assert!(is_self_approval("seat-1/coder-a", "role:coder-a"));
    }
}
