//! Secret pattern and Shannon-entropy DLP scanner.
//!
//! Mirrors `src/stigmerig/leaks.py` patterns, thresholds, and JSON schemas.

use crate::safe_walk::{
    has_sentinel_segment, read_regular_nonlink_bytes, validate_relative_path, walk_safe,
    SafeEntry, WalkOptions,
};
use crate::ScanError;
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use stigmerig_domain::sanitize::sanitize_cowan_text;
use stigmerig_domain::EphemeralSecret;

/// Default maximum file size for secret scanning (`2 MiB`).
pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
/// Default Shannon entropy threshold (bits per character).
pub const DEFAULT_ENTROPY_THRESHOLD: f64 = 4.5;
/// Default max files cap when walking without `allow_large_root`.
pub const DEFAULT_MAX_FILES: usize = 5_000;

/// Extensions eligible for secret scanning (matching Python `leaks.py`).
pub const SCANNABLE_EXTENSIONS: &[&str] = &[
    "py", "pyi", "js", "jsx", "ts", "tsx", "mjs", "cjs", "md", "json", "txt", "ps1", "sh",
    "bash", "yml", "yaml", "toml", "cfg", "ini", "sql", "rs", "go",
];

const PLACEHOLDER_PREFIXES: &[&str] = &["test_", "example", "dummy", "changeme", "xxxx"];

const DEFAULT_PATTERNS: &[(&str, &str)] = &[
    (r"__Secure-1PSID\x3d[\w-]{30,}", "YouTube __Secure-1PSID Cookie"),
    (r"SAPISID\x3d[\w-]{20,}", "YouTube SAPISID Cookie"),
    (r"\x23 Netscape HTTP Cookie File", "Netscape Cookie File Header"),
    (r"Authorization:\s*Bearer\s+[A-Za-z0-9_\-\.]{30,}", "Bearer Token"),
    (r"sk-[a-zA-Z0-9]{20,}", "OpenAI/Anthropic API Key"),
    (r"AIza[0-9A-Za-z-_]{35}", "Google API Key"),
    (r"gh[pousr]_[A-Za-z0-9_]{36,}", "GitHub Personal/App Token"),
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key ID"),
    (
        r#"(?:SESSION_SECRET|JWT_SECRET|APP_SECRET)\s*\x3d\s*['"][A-Za-z0-9_\-]{16,}['"]"#,
        "Hardcoded Session/JWT Secret",
    ),
    (
        r"\x2d{5}BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY\x2d{5}",
        "PEM Private Key Header",
    ),
    (r"ASIA[0-9A-Z]{16}", "AWS Session Access Key ID"),
    (r"sk\x2dant\x2d[A-Za-z0-9_\-]{20,}", "Anthropic API Key"),
    (r"sk\x2dproj\x2d[A-Za-z0-9_\-]{20,}", "OpenAI Project API Key"),
    (r"xox[baprs]\x2d[A-Za-z0-9\-]{10,}", "Slack Token"),
    (r"hf\x5f[A-Za-z0-9]{20,}", "HuggingFace Access Token"),
    (r"glpat\x2d[A-Za-z0-9_\-]{20,}", "GitLab Personal Access Token"),
    (r"npm\x5f[A-Za-z0-9]{36}", "npm Access Token"),
    (r"gsk\x5f[A-Za-z0-9]{20,}", "Groq API Key"),
];

const ENTROPY_ASSIGN_PATTERN: &str =
    r#"(?i)\b(?:api[_-]?key|token|secret|password|passwd|private[_-]?key|auth[_-]?token|auth)\b\s*[:=]\s*['"]([^'"]{24,})['"]"#;

/// Options for [`scan_leaks`].
#[derive(Debug, Clone, Default)]
pub struct LeaksScanOptions {
    pub paths: Option<Vec<PathBuf>>,
    pub entropy: bool,
    pub max_files: Option<usize>,
    pub allow_large_root: bool,
    pub extra_patterns: Vec<(String, String)>,
    pub exclude_dirs: Vec<String>,
    pub stop_root: Option<PathBuf>,
}

/// Redacted secret finding matching Python `leaks.py`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LeakFinding {
    pub path: String,
    pub line: usize,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entropy: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Structured warning emitted by `secrets scan --json` matching Python `leaks.py`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LeakWarning {
    #[serde(rename = "type")]
    pub kind: String,
    pub path: String,
    pub message: String,
}

impl LeakWarning {
    fn new(kind: &str, path: &str, message: &str) -> Self {
        Self {
            kind: kind.to_string(),
            path: path.to_string(),
            message: message.to_string(),
        }
    }
}

/// Report emitted by `secrets scan --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaksScanReport {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aborted_reason: Option<String>,
    pub scanned_files: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_files: Option<usize>,
    pub findings: Vec<LeakFinding>,
    pub warnings: Vec<LeakWarning>,
}

/// Compute Shannon entropy (bits/character) of `text`.
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn shannon_entropy(text: &str) -> f64 {
    if text.is_empty() {
        return 0.0;
    }
    let mut counts: BTreeMap<char, usize> = BTreeMap::new();
    let mut total = 0_usize;
    for ch in text.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    let total_f = total as f64;
    let mut ent = 0.0_f64;
    for count in counts.into_values() {
        let p = (count as f64) / total_f;
        ent -= p * p.log2();
    }
    ent
}

fn is_skipped_entropy_candidate(val: &str) -> bool {
    let low = val.trim().to_ascii_lowercase();
    let is_hex64 = low.len() == 64 && low.bytes().all(|b| b.is_ascii_hexdigit());
    is_hex64 || PLACEHOLDER_PREFIXES.iter().any(|p| low.starts_with(p))
}

fn round3(val: f64) -> f64 {
    (val * 1000.0).round() / 1000.0
}

fn is_scannable_path(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    ext.is_some_and(|e| SCANNABLE_EXTENSIONS.iter().any(|s| *s == e))
}

fn compile_patterns(extra: &[(String, String)]) -> Result<Vec<(Regex, String)>, ScanError> {
    let mut out = Vec::with_capacity(DEFAULT_PATTERNS.len() + extra.len());
    for (pat, desc) in DEFAULT_PATTERNS {
        let re = Regex::new(pat)
            .map_err(|e| ScanError::Config(format!("invalid default pattern: {e}")))?;
        out.push((re, (*desc).to_string()));
    }
    for (pat, desc) in extra {
        let re = Regex::new(pat)
            .map_err(|e| ScanError::Config(format!("invalid extra pattern: {e}")))?;
        out.push((re, desc.clone()));
    }
    Ok(out)
}

/// Scan text content for secret patterns and optional Shannon-entropy assignments.
#[must_use]
pub fn scan_text_for_leaks(
    rel_posix: &str,
    text: &str,
    use_entropy: bool,
    extra_patterns: &[(String, String)],
) -> Vec<LeakFinding> {
    let Ok(patterns) = compile_patterns(extra_patterns) else {
        return Vec::new();
    };
    let entropy_re = use_entropy.then(|| Regex::new(ENTROPY_ASSIGN_PATTERN).ok()).flatten();
    scan_content_with_compiled(rel_posix, text, &patterns, entropy_re.as_ref())
}

fn scan_entropy_line(
    clean_path: &str,
    lineno: usize,
    line: &str,
    ere: &Regex,
    findings: &mut Vec<LeakFinding>,
) {
    let trimmed = line.trim_start();
    if trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
    {
        return;
    }
    for caps in ere.captures_iter(line) {
        let Some(m) = caps.get(1) else {
            continue;
        };
        let _secret = EphemeralSecret::new(m.as_str().as_bytes().to_vec());
        if is_skipped_entropy_candidate(m.as_str()) {
            continue;
        }
        let ent = round3(shannon_entropy(m.as_str()));
        if ent >= DEFAULT_ENTROPY_THRESHOLD {
            findings.push(LeakFinding {
                path: clean_path.to_string(),
                line: lineno,
                description: format!("High-entropy credential candidate (H={ent})"),
                entropy: Some(ent),
                source: Some("entropy".to_string()),
            });
        }
    }
}

fn scan_content_with_compiled(
    rel_posix: &str,
    text: &str,
    patterns: &[(Regex, String)],
    entropy_re: Option<&Regex>,
) -> Vec<LeakFinding> {
    let clean_path = sanitize_cowan_text(rel_posix);
    let mut findings = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let lineno = idx + 1;
        for (re, desc) in patterns {
            if let Some(mat) = re.find(line) {
                let _secret = EphemeralSecret::new(mat.as_str().as_bytes().to_vec());
                findings.push(LeakFinding {
                    path: clean_path.clone(),
                    line: lineno,
                    description: desc.clone(),
                    entropy: None,
                    source: None,
                });
            }
        }
        if let Some(ere) = entropy_re {
            scan_entropy_line(&clean_path, lineno, line, ere, &mut findings);
        }
    }
    findings
}

fn resolve_explicit_target(root: &Path, p: &Path, warnings: &mut Vec<LeakWarning>) -> Option<PathBuf> {
    let raw_str = p.to_string_lossy();
    let trimmed = raw_str.trim().replace('\\', "/");
    if trimmed == "." || trimmed == "./" {
        return Some(root.to_path_buf());
    }
    let Ok(parts) = validate_relative_path(&raw_str) else {
        warnings.push(LeakWarning::new(
            "unsafe_path",
            "[REDACTED_SENTINEL_PATH]",
            "Rejected unsafe or sentinel path.",
        ));
        return None;
    };
    if has_sentinel_segment(&parts) {
        warnings.push(LeakWarning::new(
            "sentinel_path",
            "[REDACTED_SENTINEL_PATH]",
            "Rejected sentinel path.",
        ));
        return None;
    }
    let full = parts.iter().fold(root.to_path_buf(), |acc, seg| acc.join(seg));
    if !full.starts_with(root) {
        warnings.push(LeakWarning::new(
            "unsafe_path",
            "[REDACTED_SENTINEL_PATH]",
            "Rejected out-of-root path.",
        ));
        return None;
    }
    Some(full)
}

fn collect_explicit_entries(
    root: &Path,
    raw_paths: &[PathBuf],
    opts: &LeaksScanOptions,
) -> (Vec<SafeEntry>, Vec<LeakWarning>) {
    let mut warnings = Vec::new();
    let mut entries = Vec::new();
    let walk_opts = WalkOptions {
        exclude_dirs: opts.exclude_dirs.clone(),
        stop_root: opts.stop_root.clone().or_else(|| Some(root.to_path_buf())),
        ..WalkOptions::default()
    };
    for p in raw_paths {
        let Some(full) = resolve_explicit_target(root, p, &mut warnings) else {
            continue;
        };
        match walk_safe(&full, &walk_opts) {
            Ok(found) => {
                for mut e in found {
                    if let Ok(rel) = e.path.strip_prefix(root) {
                        e.rel_posix = rel.to_string_lossy().replace('\\', "/");
                    }
                    if is_scannable_path(&e.path) {
                        entries.push(e);
                    }
                }
            }
            Err(err) => warnings.push(LeakWarning::new(
                "sentinel_path",
                "[REDACTED_SENTINEL_PATH]",
                &format!("Rejected unsafe or sentinel path: {err}"),
            )),
        }
    }
    entries.sort_by(|a, b| a.rel_posix.cmp(&b.rel_posix));
    entries.dedup_by(|a, b| a.rel_posix == b.rel_posix);
    (entries, warnings)
}

fn collect_target_entries(
    root: &Path,
    opts: &LeaksScanOptions,
) -> Result<(Vec<SafeEntry>, Vec<LeakWarning>, bool), ScanError> {
    if let Some(ref raw_paths) = opts.paths {
        let (entries, warnings) = collect_explicit_entries(root, raw_paths, opts);
        return Ok((entries, warnings, false));
    }
    let walked = walk_safe(
        root,
        &WalkOptions {
            exclude_dirs: opts.exclude_dirs.clone(),
            stop_root: opts.stop_root.clone(),
            ..WalkOptions::default()
        },
    )?;
    let entries: Vec<SafeEntry> = walked.into_iter().filter(|e| is_scannable_path(&e.path)).collect();
    let cap = opts.max_files.unwrap_or(DEFAULT_MAX_FILES);
    let exceeded = !opts.allow_large_root && entries.len() > cap;
    Ok((entries, Vec::new(), exceeded))
}

/// Scan `root` (or explicit `opts.paths`) for secrets and high-entropy assignments.
///
/// # Errors
/// Returns [`ScanError`] on invalid configuration or unsafe paths.
pub fn scan_leaks(root: &Path, opts: &LeaksScanOptions) -> Result<LeaksScanReport, ScanError> {
    let patterns = compile_patterns(&opts.extra_patterns)?;
    let entropy_re = opts
        .entropy
        .then(|| Regex::new(ENTROPY_ASSIGN_PATTERN))
        .transpose()
        .map_err(|e| ScanError::Config(format!("invalid entropy regex: {e}")))?;
    let (entries, warnings, exceeded) = collect_target_entries(root, opts)?;
    if exceeded {
        let cap = opts.max_files.unwrap_or(DEFAULT_MAX_FILES);
        return Ok(LeaksScanReport {
            ok: false,
            aborted_reason: Some("max_files_exceeded".to_string()),
            scanned_files: entries.len(),
            max_files: Some(cap),
            findings: Vec::new(),
            warnings: Vec::new(),
        });
    }
    let mut findings: Vec<LeakFinding> = entries
        .par_iter()
        .flat_map_iter(|entry| {
            let Ok(raw) = read_regular_nonlink_bytes(&entry.path, MAX_FILE_BYTES) else {
                return Vec::new();
            };
            let text = String::from_utf8_lossy(&raw);
            scan_content_with_compiled(&entry.rel_posix, &text, &patterns, entropy_re.as_ref())
        })
        .collect();
    findings.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.description.cmp(&b.description))
    });
    Ok(LeaksScanReport {
        ok: findings.is_empty(),
        aborted_reason: None,
        scanned_files: entries.len(),
        max_files: None,
        findings,
        warnings,
    })
}
