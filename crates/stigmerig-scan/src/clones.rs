//! Type-2 identifier-normalized SHA-256 clone detector (leaf module, zero `health` coupling).
//!
//! Mirrors `src/stigmerig/health.py:find_cross_module_clones`.

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

const CLONE_KEYWORDS: &[&str] = &[
    "and", "as", "async", "await", "break", "case", "catch", "class", "const", "continue", "def",
    "default", "defer", "elif", "else", "enum", "except", "export", "false", "finally", "fn",
    "for", "from", "func", "function", "go", "if", "impl", "import", "in", "interface", "is",
    "lambda", "let", "loop", "match", "mut", "nil", "none", "not", "null", "or", "pass", "pub",
    "raise", "range", "return", "select", "self", "struct", "switch", "throw", "true", "try",
    "type", "typeof", "undefined", "unsafe", "use", "var", "while", "with", "yield",
];

/// Plain unit input consumed by [`find_clones_from_inputs`] to avoid a `clones <-> health` cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneUnitInput {
    pub path: String,
    pub name: String,
    pub line_number: usize,
    pub body_stmts: usize,
    pub clone_hash: String,
}

/// Single occurrence inside a [`CloneFinding`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloneUnitRef {
    pub path: String,
    pub unit: String,
    pub line_number: usize,
    pub body_stmts: usize,
}

/// Cross-module clone finding matching Python `health.py`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloneFinding {
    pub clone_hash: String,
    pub statement_count: usize,
    pub occurrences: Vec<CloneUnitRef>,
}

/// Return `true` if `rel_path` belongs to a test directory or test file name.
#[must_use]
pub fn is_test_source_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let parts: Vec<String> = norm
        .split('/')
        .filter(|p| !p.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let Some((name, dirs)) = parts.split_last() else {
        return false;
    };
    if dirs
        .iter()
        .any(|d| matches!(d.as_str(), "tests" | "test" | "__tests__"))
    {
        return true;
    }
    name.starts_with("test_")
        && Path::new(name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
        || name.ends_with("_test.py")
        || name.ends_with("_test.go")
        || name.contains(".test.")
        || name.contains(".spec.")
}

/// Compute identifier-normalized Type-2 SHA-256 fingerprint for a unit body.
#[must_use]
pub fn compute_clone_hash(body: &str) -> String {
    let Ok(tok_re) = Regex::new(
        r"[A-Za-z_]\w*|\d+(?:\.\d+)?|=>|&&|\|\||[=!<>]=|[{}()\[\].,:;+\-*/%<>!&|^~?]",
    ) else {
        return String::new();
    };
    let mut id_map: HashMap<String, String> = HashMap::new();
    let mut norm_tokens: Vec<String> = Vec::new();
    for mat in tok_re.find_iter(body) {
        let tok = mat.as_str();
        let first = tok.as_bytes().first().copied().unwrap_or(0);
        if first.is_ascii_alphabetic() || first == b'_' {
            if CLONE_KEYWORDS.contains(&tok) {
                norm_tokens.push(tok.to_string());
            } else {
                let next_id = id_map.len();
                let mapped = id_map
                    .entry(tok.to_string())
                    .or_insert_with(|| format!("_id{next_id}"));
                norm_tokens.push(mapped.clone());
            }
        } else {
            norm_tokens.push(tok.to_string());
        }
    }
    let joined = norm_tokens.join("|");
    let mut hasher = Sha256::new();
    hasher.update(joined.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Detect cross-module Type-2 clones across standalone files (whole-file fingerprint).
#[must_use]
pub fn find_clones(files: &[PathBuf], min_stmts: usize) -> Vec<CloneFinding> {
    let mut inputs = Vec::new();
    for path in files {
        let rel_str = path.to_string_lossy().replace('\\', "/");
        if is_test_source_path(&rel_str) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };
        let stmts = content
            .lines()
            .map(str::trim)
            .filter(|ln| !ln.is_empty() && !ln.starts_with("//") && !ln.starts_with('#'))
            .count();
        if stmts >= min_stmts {
            inputs.push(CloneUnitInput {
                path: rel_str,
                name: "<module>".to_string(),
                line_number: 1,
                body_stmts: stmts,
                clone_hash: compute_clone_hash(&content),
            });
        }
    }
    find_clones_from_inputs(&inputs, min_stmts)
}

/// Detect cross-module clones from pre-measured unit inputs.
#[must_use]
pub fn find_clones_from_inputs(inputs: &[CloneUnitInput], min_stmts: usize) -> Vec<CloneFinding> {
    let mut buckets: BTreeMap<String, Vec<CloneUnitRef>> = BTreeMap::new();
    for unit in inputs {
        if is_test_source_path(&unit.path) || unit.body_stmts < min_stmts {
            continue;
        }
        buckets
            .entry(unit.clone_hash.clone())
            .or_default()
            .push(CloneUnitRef {
                path: unit.path.clone(),
                unit: unit.name.clone(),
                line_number: unit.line_number,
                body_stmts: unit.body_stmts,
            });
    }
    let mut groups = Vec::new();
    for (clone_hash, mut occs) in buckets {
        let distinct_files: BTreeSet<&str> = occs.iter().map(|o| o.path.as_str()).collect();
        if distinct_files.len() >= 2 {
            occs.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.line_number.cmp(&b.line_number)));
            let statement_count = occs.iter().map(|o| o.body_stmts).max().unwrap_or(0);
            groups.push(CloneFinding {
                clone_hash,
                statement_count,
                occurrences: occs,
            });
        }
    }
    groups
}
