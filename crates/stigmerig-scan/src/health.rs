//! Parallel Core-4 health scanner (Python shadow-only per Decision 4).
//!
//! Mirrors `src/stigmerig/health.py` metrics, ratchets, and JSON schema.

use crate::clones::{compute_clone_hash, find_clones_from_inputs, CloneFinding, CloneUnitInput};
pub use crate::clones::is_test_source_path;
use crate::lexer::{mask_rust_cfg_test_blocks, mask_source};
use crate::safe_walk::{read_regular_nonlink_bytes, walk_safe, SafeEntry, WalkOptions};
use crate::ScanError;
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// Maximum file size scanned for health metrics (`2 MiB`).
pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
const CODE_EXTS: &[&str] = &["py", "pyi", "ts", "tsx", "js", "jsx", "mjs", "cjs", "rs", "go"];
const CONTROL_KW: &[&str] = &["if", "for", "while", "switch", "catch", "else", "return", "match"];

/// Options for [`scan_health`].
#[derive(Debug, Clone)]
pub struct HealthScanOptions {
    pub max_loc: usize,
    pub max_cc: usize,
    pub max_params: usize,
    pub min_clone_stmts: usize,
    pub allow_py_shadow: bool,
    pub exclude_dirs: Vec<String>,
    pub stop_root: Option<std::path::PathBuf>,
}

impl Default for HealthScanOptions {
    fn default() -> Self {
        Self {
            max_loc: 60,
            max_cc: 15,
            max_params: 6,
            min_clone_stmts: 12,
            allow_py_shadow: false,
            exclude_dirs: Vec::new(),
            stop_root: None,
        }
    }
}

/// Measured unit metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeasuredUnit {
    pub name: String,
    pub kind: String,
    pub line_number: usize,
    pub loc: usize,
    pub cc: usize,
    pub params: usize,
    pub body_stmts: usize,
    pub clone_hash: String,
}

/// Health violation row matching Python `health.py:_evaluate_unit_ratchet`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthViolation {
    pub path: String,
    pub unit: String,
    pub metric: String,
    pub before: Option<usize>,
    pub after: usize,
    pub limit: usize,
}

/// Report emitted by `health scan --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthScanReport {
    pub ok: bool,
    pub violations: Vec<HealthViolation>,
    pub clones: Vec<CloneFinding>,
    pub units_checked: usize,
    pub max_unit_cc: usize,
}

fn is_code_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .is_some_and(|e| CODE_EXTS.iter().any(|c| *c == e))
}

fn is_py_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .is_some_and(|e| e == "py" || e == "pyi")
}

fn split_top_commas(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0_usize;
    for (idx, ch) in text.char_indices() {
        match ch {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                if let Some(seg) = text.get(start..idx) {
                    parts.push(seg);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if let Some(tail) = text.get(start..) {
        parts.push(tail);
    }
    parts
}

fn count_brace_params(raw_params: &str, lang: &str) -> usize {
    let cleaned = raw_params.trim();
    if cleaned.is_empty() {
        return 0;
    }
    let self_re = (lang == "rust")
        .then(|| Regex::new(r"^(?:&\s*(?:mut\s+)?)?(?:mut\s+)?self\b").ok())
        .flatten();
    let mut count = 0_usize;
    for part in split_top_commas(cleaned) {
        let tok = part.trim();
        if tok.is_empty() {
            continue;
        }
        if self_re.as_ref().is_some_and(|r| r.is_match(tok)) {
            continue;
        }
        count += 1;
    }
    count
}

fn brace_body_cc(body: &str, lang: &str) -> usize {
    let mut cc = 1_usize;
    if let Ok(kw_re) = Regex::new(r"\b(?:if|for|while|loop|case|catch)\b") {
        cc += kw_re.find_iter(body).count();
    }
    if let Ok(op_re) = Regex::new(r"&&|\|\|") {
        cc += op_re.find_iter(body).count();
    }
    // Count ternary `?` not followed by `.` or `?` without regex lookahead.
    let bytes = body.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'?' && !matches!(bytes.get(idx + 1), Some(b'.' | b'?')) {
            cc += 1;
        }
    }
    if lang == "rust" {
        cc += body.matches("=>").count();
    }
    cc
}

fn brace_body_stmts(body: &str) -> usize {
    let trimmed = body.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or(trimmed);
    inner
        .replace(['{', '}', ';'], "\n")
        .lines()
        .map(str::trim)
        .filter(|ln| !ln.is_empty() && !matches!(*ln, "else" | "{" | "}"))
        .count()
}

fn find_matching_brace(text: &str, open_idx: usize) -> usize {
    let bytes = text.as_bytes();
    let mut depth = 0_usize;
    for (idx, &b) in bytes.iter().enumerate().skip(open_idx) {
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return idx + 1;
            }
        }
    }
    text.len()
}

fn find_brace_headers(clean: &str, lang: &str) -> Vec<(usize, String, String, usize)> {
    let raw_pats: &[&str] = match lang {
        "rust" => &[
            r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)[^{;]*\{",
        ],
        "go" => &[
            r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?\(([^)]*)\)[^{]*\{",
        ],
        _ => &[
            r"(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)[^{;]*\{",
            r"(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?\(([^)]*)\)\s*(?::[^=>]+)?=>\s*\{",
            r"(?m)^[ \t]*(?:(?:public|private|protected|static|async|readonly)\s+)*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)\s*(?::[^{;\n]+)?\{",
        ],
    };
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    for pat in raw_pats {
        let Ok(re) = Regex::new(pat) else {
            continue;
        };
        for caps in re.captures_iter(clean) {
            let (Some(whole), Some(name_m), Some(params_m)) =
                (caps.get(0), caps.get(1), caps.get(2))
            else {
                continue;
            };
            let name = name_m.as_str();
            let brace_idx = whole.end().saturating_sub(1);
            if CONTROL_KW.contains(&name) || !seen.insert(brace_idx) {
                continue;
            }
            found.push((whole.start(), name.to_string(), params_m.as_str().to_string(), brace_idx));
        }
    }
    found.sort_by_key(|item| item.0);
    found
}

fn measure_brace_units(path: &Path, content: &str, lang: &str) -> Vec<MeasuredUnit> {
    let base = if lang == "rust" {
        mask_rust_cfg_test_blocks(content)
    } else {
        content.to_string()
    };
    let clean = mask_source(path, &base).masked;
    let nl_offsets: Vec<usize> = clean
        .bytes()
        .enumerate()
        .filter_map(|(i, b)| (b == b'\n').then_some(i))
        .collect();
    let mut units = Vec::new();
    for (start_idx, name, raw_params, brace_idx) in find_brace_headers(&clean, lang) {
        let end_idx = find_matching_brace(&clean, brace_idx);
        let body = clean.get(brace_idx..end_idx).unwrap_or("");
        let start_line = nl_offsets.partition_point(|&off| off < start_idx) + 1;
        let end_line = nl_offsets.partition_point(|&off| off < end_idx) + 1;
        units.push(MeasuredUnit {
            name,
            kind: "function".to_string(),
            line_number: start_line,
            loc: end_line.saturating_sub(start_line) + 1,
            cc: brace_body_cc(body, lang),
            params: count_brace_params(&raw_params, lang),
            body_stmts: brace_body_stmts(body),
            clone_hash: compute_clone_hash(body),
        });
    }
    units
}

fn count_indent(line: &str) -> usize {
    line.bytes().take_while(|b| *b == b' ' || *b == b'\t').count()
}

fn measure_python_shadow_units(content: &str) -> Vec<MeasuredUnit> {
    let Ok(def_re) = Regex::new(r"^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)") else {
        return Vec::new();
    };
    let Ok(branch_re) = Regex::new(r"\b(?:if|elif|for|while|except|with|and|or)\b") else {
        return Vec::new();
    };
    let lines: Vec<&str> = content.lines().collect();
    let mut units = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let Some(caps) = def_re.captures(trimmed) else {
            continue;
        };
        let (Some(name_m), Some(params_m)) = (caps.get(1), caps.get(2)) else {
            continue;
        };
        let indent = count_indent(line);
        let mut end = idx + 1;
        while let Some(next_ln) = lines.get(end) {
            let nt = next_ln.trim();
            if !nt.is_empty() && !nt.starts_with('#') && count_indent(next_ln) <= indent {
                break;
            }
            end += 1;
        }
        let body = lines
            .get(idx + 1..end)
            .map_or_else(String::new, |s| s.join("\n"));
        let params = split_top_commas(params_m.as_str())
            .into_iter()
            .map(|p| p.split([':', '=']).next().unwrap_or("").trim())
            .filter(|p| !p.is_empty() && *p != "self" && *p != "cls")
            .count();
        let stmts = body
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .count();
        units.push(MeasuredUnit {
            name: name_m.as_str().to_string(),
            kind: "function".to_string(),
            line_number: idx + 1,
            loc: end.saturating_sub(idx),
            cc: 1 + branch_re.find_iter(&body).count(),
            params,
            body_stmts: stmts,
            clone_hash: compute_clone_hash(&body),
        });
    }
    units
}

/// Measure Core-4 units for a single file buffer.
#[must_use]
pub fn measure_units(path: &Path, content: &str) -> Vec<MeasuredUnit> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("rs") => measure_brace_units(path, content, "rust"),
        Some("go") => measure_brace_units(path, content, "go"),
        Some("ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs") => {
            measure_brace_units(path, content, "ts")
        }
        Some("py" | "pyi") => measure_python_shadow_units(content),
        _ => Vec::new(),
    }
}

/// Evaluate monotonic unit ceilings against an optional baseline unit.
#[must_use]
pub fn evaluate_unit_ratchet(
    rel: &str,
    unit: &MeasuredUnit,
    base: Option<&MeasuredUnit>,
    opts: &HealthScanOptions,
) -> Vec<HealthViolation> {
    let checks = [
        ("loc", unit.loc, base.map(|b| b.loc), opts.max_loc),
        ("cc", unit.cc, base.map(|b| b.cc), opts.max_cc),
        ("params", unit.params, base.map(|b| b.params), opts.max_params),
    ];
    let mut out = Vec::new();
    for (metric, after, before, limit) in checks {
        let ceiling = before.map_or(limit, |b| limit.max(b));
        if after > ceiling {
            out.push(HealthViolation {
                path: rel.to_string(),
                unit: unit.name.clone(),
                metric: metric.to_string(),
                before,
                after,
                limit,
            });
        }
    }
    out
}

fn scan_one_health_entry(
    entry: &SafeEntry,
    opts: &HealthScanOptions,
) -> (String, Vec<MeasuredUnit>, Vec<HealthViolation>, usize) {
    let Ok(raw) = read_regular_nonlink_bytes(&entry.path, MAX_FILE_BYTES) else {
        return (entry.rel_posix.clone(), Vec::new(), Vec::new(), 0);
    };
    let text = String::from_utf8_lossy(&raw);
    let units = measure_units(&entry.path, &text);
    let mut violations = Vec::new();
    let mut max_cc = 0_usize;
    for unit in &units {
        max_cc = max_cc.max(unit.cc);
        violations.extend(evaluate_unit_ratchet(&entry.rel_posix, unit, None, opts));
    }
    (entry.rel_posix.clone(), units, violations, max_cc)
}

/// Scan `root` for Core-4 unit violations and cross-module Type-2 clones.
///
/// # Errors
/// Returns [`ScanError::PyAstParityUnverified`] when `.py` files exist and shadow mode is off.
pub fn scan_health(root: &Path, opts: &HealthScanOptions) -> Result<HealthScanReport, ScanError> {
    let entries: Vec<SafeEntry> = walk_safe(
        root,
        &WalkOptions {
            exclude_dirs: opts.exclude_dirs.clone(),
            stop_root: opts.stop_root.clone(),
            ..WalkOptions::default()
        },
    )?
    .into_iter()
    .filter(|e| is_code_path(&e.path))
    .collect();
    if !opts.allow_py_shadow && entries.iter().any(|e| is_py_path(&e.path)) {
        return Err(ScanError::PyAstParityUnverified);
    }
    let results: Vec<(String, Vec<MeasuredUnit>, Vec<HealthViolation>, usize)> = entries
        .par_iter()
        .map(|entry| scan_one_health_entry(entry, opts))
        .collect();
    let mut clone_inputs = Vec::new();
    let mut violations = Vec::new();
    let mut units_checked = 0_usize;
    let mut max_unit_cc = 0_usize;
    for (rel, units, viols, ucc) in results {
        units_checked += units.len();
        max_unit_cc = max_unit_cc.max(ucc);
        violations.extend(viols);
        for u in units {
            clone_inputs.push(CloneUnitInput {
                path: rel.clone(),
                name: u.name,
                line_number: u.line_number,
                body_stmts: u.body_stmts,
                clone_hash: u.clone_hash,
            });
        }
    }
    violations.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.unit.cmp(&b.unit))
            .then_with(|| a.metric.cmp(&b.metric))
    });
    let clones = find_clones_from_inputs(&clone_inputs, opts.min_clone_stmts);
    Ok(HealthScanReport {
        ok: violations.is_empty() && clones.is_empty(),
        violations,
        clones,
        units_checked,
        max_unit_cc,
    })
}
