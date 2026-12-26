//! Linear-time Thompson DFA trap scanner with `ReDoS` immunity.
//!
//! Mirrors `src/stigmerig/traps_engine.py` JSON schema and caps.

use crate::lexer::{mask_comments_only, mask_rust_cfg_test_blocks};
use crate::safe_walk::{read_regular_nonlink_bytes, walk_safe, SafeEntry, WalkOptions};
use crate::ScanError;
use rayon::prelude::*;
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::{Deserialize, Serialize};
use std::path::Path;
use stigmerig_domain::sanitize::sanitize_cowan_text;

/// Maximum violations emitted per scanned file.
pub const MAX_VIOLATIONS_PER_FILE: usize = 500;
/// Maximum file size scanned by traps (`2 MiB`).
pub const MAX_FILE_SIZE: usize = 2 * 1024 * 1024;
/// Default excluded trap registry filenames.
pub const DEFAULT_EXCLUDED_FILENAMES: &[&str] = &[
    "traps.json",
    "stigmerig.traps.json",
    "Trap_Invariants.json",
];

/// Loaded trap definition from `traps.json` or starter packs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrapDef {
    pub trap_id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub forbidden: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default)]
    pub trigger_pattern: String,
    #[serde(default)]
    pub file_glob: String,
    #[serde(default)]
    pub target_globs: Vec<String>,
    #[serde(default)]
    pub match_mode: String,
    #[serde(default)]
    pub ignore_comments: bool,
    #[serde(default)]
    pub status: String,
}

/// Options for [`scan_traps`].
#[derive(Debug, Clone, Default)]
pub struct TrapScanOptions {
    pub registry: String,
    pub registries: Vec<String>,
    pub strict_dfa: bool,
    pub exclude_dirs: Vec<String>,
    pub stop_root: Option<std::path::PathBuf>,
}

/// Single trap violation row matching Python `traps_engine.py`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrapViolation {
    pub trap_id: String,
    pub title: String,
    pub domain: String,
    pub forbidden: String,
    pub remediation: String,
    pub file: String,
    pub line: usize,
    pub snippet: String,
}

/// Report emitted by `traps scan --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrapScanReport {
    pub ok: bool,
    pub registry: String,
    pub registries: Vec<String>,
    pub active_traps: usize,
    pub scanned_files: usize,
    pub violations: Vec<TrapViolation>,
}

/// Validate all active trap patterns compile as linear-time Thompson DFAs.
///
/// # Errors
/// Returns [`ScanError::NonlinearPattern`] containing every failing trap ID.
pub fn validate_linear_traps(traps: &[TrapDef]) -> Result<(), ScanError> {
    let mut nonlinear = Vec::new();
    for trap in traps {
        let pat = trap.trigger_pattern.trim();
        if pat.is_empty() {
            continue;
        }
        let is_multiline = trap.match_mode.eq_ignore_ascii_case("multiline");
        let built = RegexBuilder::new(pat)
            .multi_line(is_multiline)
            .dot_matches_new_line(is_multiline)
            .build();
        if built.is_err() {
            let id = if trap.trap_id.is_empty() {
                "TRAP-UNKNOWN".to_string()
            } else {
                trap.trap_id.clone()
            };
            nonlinear.push(id);
        }
    }
    if !nonlinear.is_empty() {
        nonlinear.sort();
        nonlinear.dedup();
        return Err(ScanError::NonlinearPattern {
            nonlinear_trap_ids: nonlinear,
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Default, Deserialize)]
struct RawTrapDef {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    trap_id: Option<String>,
    #[serde(default)]
    title: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    forbidden: Option<String>,
    #[serde(default)]
    forbidden_claim_or_action: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    remediation: Option<String>,
    #[serde(default)]
    remediation_atom: Option<String>,
    #[serde(default)]
    trigger_pattern: String,
    #[serde(default)]
    file_glob: String,
    #[serde(default)]
    target_globs: Vec<String>,
    #[serde(default)]
    match_mode: String,
    #[serde(default)]
    ignore_comments: bool,
    #[serde(default)]
    status: String,
}

fn first_nonempty(candidates: &[Option<String>]) -> String {
    for s in candidates.iter().flatten() {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    String::new()
}

impl From<RawTrapDef> for TrapDef {
    fn from(raw: RawTrapDef) -> Self {
        Self {
            trap_id: first_nonempty(&[raw.trap_id, raw.id]),
            title: raw.title,
            domain: raw.domain,
            forbidden: first_nonempty(&[raw.forbidden, raw.forbidden_claim_or_action, raw.reason]),
            remediation: first_nonempty(&[raw.remediation, raw.remediation_atom]),
            trigger_pattern: raw.trigger_pattern,
            file_glob: raw.file_glob,
            target_globs: raw.target_globs,
            match_mode: raw.match_mode,
            ignore_comments: raw.ignore_comments,
            status: raw.status,
        }
    }
}

/// Load promoted traps from a `traps.json` registry file.
///
/// # Errors
/// Returns [`ScanError`] if the file is unsafe or contains invalid JSON.
pub fn load_promoted_traps_file(path: &Path) -> Result<Vec<TrapDef>, ScanError> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let raw = read_regular_nonlink_bytes(path, MAX_FILE_SIZE)?;
    let val: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| ScanError::Config(format!("parse traps {}: {e}", path.display())))?;
    let Some(arr) = val.get("traps").and_then(serde_json::Value::as_array) else {
        return Err(ScanError::Config("missing 'traps' array".to_string()));
    };
    let mut out = Vec::new();
    for item in arr {
        let status = item
            .get("status")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("promoted");
        if status != "promoted" {
            continue;
        }
        let parsed: RawTrapDef = serde_json::from_value(item.clone())
            .map_err(|e| ScanError::Config(format!("parse trap entry {}: {e}", path.display())))?;
        let def = TrapDef::from(parsed);
        if !def.trigger_pattern.trim().is_empty() {
            out.push(def);
        }
    }
    Ok(out)
}

struct CompiledTrap {
    def: TrapDef,
    regex: Regex,
    multiline: bool,
    rust_cfg_mask: bool,
    globs: Vec<String>,
}

fn compile_traps(traps: &[TrapDef]) -> Result<(Vec<CompiledTrap>, Option<RegexSet>), ScanError> {
    let mut compiled = Vec::new();
    let mut patterns = Vec::new();
    let mut nonlinear = Vec::new();
    for def in traps {
        let pat = def.trigger_pattern.trim();
        if pat.is_empty() {
            continue;
        }
        let multiline = def.match_mode.eq_ignore_ascii_case("multiline");
        let built = RegexBuilder::new(pat)
            .multi_line(multiline)
            .dot_matches_new_line(multiline)
            .build();
        let Ok(regex) = built else {
            let id = if def.trap_id.is_empty() {
                "TRAP-UNKNOWN".to_string()
            } else {
                def.trap_id.clone()
            };
            nonlinear.push(id);
            continue;
        };
        let mut globs = def.target_globs.clone();
        if !def.file_glob.trim().is_empty() {
            globs.push(def.file_glob.trim().to_string());
        }
        let rust_cfg_mask = globs.iter().any(|g| {
            let t = g.trim().to_ascii_lowercase();
            t.starts_with('!') && (t.contains("test") || t.contains("bench"))
        });
        patterns.push(pat.to_string());
        compiled.push(CompiledTrap {
            def: def.clone(),
            regex,
            multiline,
            rust_cfg_mask,
            globs,
        });
    }
    if !nonlinear.is_empty() {
        nonlinear.sort();
        nonlinear.dedup();
        return Err(ScanError::NonlinearPattern {
            nonlinear_trap_ids: nonlinear,
        });
    }
    let set = if patterns.len() <= 1 {
        None
    } else {
        Some(
            RegexSetBuilder::new(&patterns)
                .multi_line(true)
                .build()
                .map_err(|e| ScanError::Config(format!("compile RegexSet: {e}")))?,
        )
    };
    Ok((compiled, set))
}

/// Match a POSIX glob pattern supporting `*`, `**`, and `?` wildcards.
#[must_use]
pub fn simple_glob_match(pattern: &str, text: &str) -> bool {
    let p_bytes = pattern.as_bytes();
    let t_bytes = text.as_bytes();
    let (mut pi, mut ti) = (0_usize, 0_usize);
    let mut saved_pat: Option<usize> = None;
    let mut saved_txt = 0_usize;
    while ti < t_bytes.len() {
        let pc = p_bytes.get(pi).copied();
        let tc = t_bytes.get(ti).copied();
        if pc == Some(b'*') {
            if p_bytes.get(pi + 1) == Some(&b'*') {
                pi += 2;
                if p_bytes.get(pi) == Some(&b'/') {
                    pi += 1;
                }
                saved_pat = Some(pi);
                saved_txt = ti;
                continue;
            }
            saved_pat = Some(pi + 1);
            saved_txt = ti;
            pi += 1;
        } else if pc == Some(b'?') || pc == tc {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = saved_pat {
            saved_txt += 1;
            ti = saved_txt;
            pi = sp;
        } else {
            return false;
        }
    }
    while matches!(p_bytes.get(pi), Some(b'*')) {
        pi += 1;
    }
    pi == p_bytes.len()
}

fn trap_matches_path(globs: &[String], rel_posix: &str) -> bool {
    let includes: Vec<&str> = globs
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.starts_with('!'))
        .collect();
    let excludes: Vec<&str> = globs
        .iter()
        .filter_map(|s| s.trim().strip_prefix('!'))
        .filter(|s| !s.is_empty())
        .collect();
    let basename = rel_posix.rsplit('/').next().unwrap_or(rel_posix);
    let matched = includes.is_empty()
        || includes.iter().any(|g| {
            let pat = g.replace('\\', "/");
            if pat.contains('/') {
                simple_glob_match(&pat, rel_posix)
            } else {
                simple_glob_match(&pat, basename)
            }
        });
    if !matched {
        return false;
    }
    !excludes.iter().any(|g| {
        let pat = g.replace('\\', "/");
        simple_glob_match(&pat, rel_posix) || simple_glob_match(&pat, basename)
    })
}

fn make_violation(def: &TrapDef, rel_posix: &str, line: usize, raw_snippet: &str) -> TrapViolation {
    let bounded: String = raw_snippet.trim_start().chars().take(256).collect();
    let clean: String = sanitize_cowan_text(&bounded).chars().take(100).collect();
    TrapViolation {
        trap_id: if def.trap_id.is_empty() {
            "TRAP-UNKNOWN".to_string()
        } else {
            def.trap_id.clone()
        },
        title: def.title.clone(),
        domain: def.domain.clone(),
        forbidden: def.forbidden.clone(),
        remediation: def.remediation.clone(),
        file: sanitize_cowan_text(rel_posix),
        line,
        snippet: clean,
    }
}

fn collect_trap_hits(
    trap: &CompiledTrap,
    scan_text: &str,
    orig_lines: &[&str],
    rel_posix: &str,
    out: &mut Vec<TrapViolation>,
) {
    if trap.multiline {
        let mut line_no = 1_usize;
        let mut last_pos = 0_usize;
        for mat in trap.regex.find_iter(scan_text) {
            if out.len() >= MAX_VIOLATIONS_PER_FILE {
                break;
            }
            if let Some(chunk) = scan_text.get(last_pos..mat.start()) {
                line_no += chunk.matches('\n').count();
            }
            last_pos = mat.start();
            out.push(make_violation(&trap.def, rel_posix, line_no, mat.as_str()));
        }
        return;
    }
    for (idx, line) in scan_text.lines().enumerate() {
        if out.len() >= MAX_VIOLATIONS_PER_FILE {
            break;
        }
        if trap.regex.is_match(line) {
            let orig = orig_lines.get(idx).copied().unwrap_or(line);
            out.push(make_violation(&trap.def, rel_posix, idx + 1, orig));
        }
    }
}

/// Scan a single text buffer against compiled linear traps (used by `gate` and `scan_traps`).
#[must_use]
pub fn scan_text_for_traps_linear(
    rel_posix: &str,
    orig_content: &str,
    traps: &[TrapDef],
) -> Vec<TrapViolation> {
    let Ok((compiled, _set)) = compile_traps(traps) else {
        return Vec::new();
    };
    scan_content_with_compiled(Path::new(rel_posix), rel_posix, orig_content, &compiled)
}

fn scan_content_with_compiled(
    path: &Path,
    rel_posix: &str,
    orig_content: &str,
    compiled: &[CompiledTrap],
) -> Vec<TrapViolation> {
    let orig_lines: Vec<&str> = orig_content.lines().collect();
    let mut out = Vec::new();
    for trap in compiled {
        if out.len() >= MAX_VIOLATIONS_PER_FILE {
            break;
        }
        if !trap_matches_path(&trap.globs, rel_posix) {
            continue;
        }
        let is_rust = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("rs"));
        let scan_text = if trap.def.ignore_comments {
            mask_comments_only(path, orig_content, trap.rust_cfg_mask)
        } else if trap.rust_cfg_mask && is_rust {
            mask_rust_cfg_test_blocks(orig_content)
        } else {
            orig_content.to_string()
        };
        collect_trap_hits(trap, &scan_text, &orig_lines, rel_posix, &mut out);
    }
    out
}

fn is_excluded_registry_file(rel_posix: &str) -> bool {
    let name = rel_posix.rsplit('/').next().unwrap_or(rel_posix);
    DEFAULT_EXCLUDED_FILENAMES
        .iter()
        .any(|ex| ex.eq_ignore_ascii_case(name))
}

fn scan_one_entry(
    entry: &SafeEntry,
    compiled: &[CompiledTrap],
    set: Option<&RegexSet>,
) -> (usize, Vec<TrapViolation>) {
    if is_excluded_registry_file(&entry.rel_posix) {
        return (0, Vec::new());
    }
    let Ok(raw) = read_regular_nonlink_bytes(&entry.path, MAX_FILE_SIZE) else {
        return (0, Vec::new());
    };
    let content = String::from_utf8_lossy(&raw);
    let hit_any = set.map_or_else(
        || compiled.iter().any(|t| t.regex.is_match(&content)),
        |s| s.is_match(&content),
    );
    if !hit_any {
        return (1, Vec::new());
    }
    let hits = scan_content_with_compiled(&entry.path, &entry.rel_posix, &content, compiled);
    (1, hits)
}

/// Scan `root` against `traps` using linear-time Thompson DFA matching.
///
/// # Errors
/// Returns [`ScanError::NonlinearPattern`] when any active trap requires backtracking.
pub fn scan_traps(
    root: &Path,
    traps: &[TrapDef],
    opts: &TrapScanOptions,
) -> Result<TrapScanReport, ScanError> {
    let (compiled, set) = compile_traps(traps)?;
    let entries = walk_safe(
        root,
        &WalkOptions {
            exclude_dirs: opts.exclude_dirs.clone(),
            stop_root: opts.stop_root.clone(),
            ..WalkOptions::default()
        },
    )?;
    if compiled.is_empty() {
        let scanned_files = entries
            .iter()
            .filter(|e| !is_excluded_registry_file(&e.rel_posix))
            .count();
        return Ok(TrapScanReport {
            ok: true,
            registry: opts.registry.clone(),
            registries: opts.registries.clone(),
            active_traps: 0,
            scanned_files,
            violations: Vec::new(),
        });
    }
    let results: Vec<(usize, Vec<TrapViolation>)> = if entries.len() <= 4 {
        entries
            .iter()
            .map(|entry| scan_one_entry(entry, &compiled, set.as_ref()))
            .collect()
    } else {
        entries
            .par_iter()
            .map(|entry| scan_one_entry(entry, &compiled, set.as_ref()))
            .collect()
    };
    let mut scanned_files = 0_usize;
    let mut violations = Vec::new();
    for (count, hits) in results {
        scanned_files += count;
        violations.extend(hits);
    }
    violations.sort_by(|a, b| {
        a.file
            .cmp(&b.file)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.trap_id.cmp(&b.trap_id))
    });
    Ok(TrapScanReport {
        ok: violations.is_empty(),
        registry: opts.registry.clone(),
        registries: opts.registries.clone(),
        active_traps: compiled.len(),
        scanned_files,
        violations,
    })
}
