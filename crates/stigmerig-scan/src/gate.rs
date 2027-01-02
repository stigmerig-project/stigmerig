//! Incremental git-blob `gate --changed` engine (zero `stigmerig-store` coupling).
//!
//! Mirrors `src/stigmerig/gate.py` JSON keys and fallback contracts.

use crate::blob_cache::{
    cache_file_path, compute_config_digest, hash_blob_bytes, is_cache_bypassed,
    load_cache_with_git, save_cache_with_git, touch_lru_entry, BlobCacheEntry, GitChangedSnapshot,
    DEFAULT_MAX_ENTRIES,
};
use crate::health::{evaluate_unit_ratchet, is_test_source_path, measure_units, HealthScanOptions};
use crate::leaks::{scan_text_for_leaks, DEFAULT_ENTROPY_THRESHOLD};
use crate::safe_walk::{
    has_reparse_ancestor, has_sentinel_ancestor, has_sentinel_segment, is_excluded_dir_name,
    is_reparse_or_junction, read_regular_nonlink_bytes, validate_relative_path, walk_safe,
    WalkOptions,
};
use crate::traps::{
    load_promoted_traps_file, scan_text_for_traps_linear, simple_glob_match, validate_linear_traps,
    TrapDef,
};
use crate::ScanError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;

const MAX_GATE_FILE_BYTES: usize = 2 * 1024 * 1024;
const GIT_ENV_STRIP: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_EXTERNAL_DIFF",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
];

/// Plain serde task context supplied by `stigmerig-cli` so `stigmerig-scan` stays store-free.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskGateContext {
    pub task_id: Option<String>,
    pub tags: Vec<String>,
    pub archetype: Option<String>,
    pub locked_tests: Vec<String>,
    pub high_friction_tags: Vec<String>,
    pub high_friction_globs: Vec<String>,
    pub enforce_test_lock: bool,
}

/// Options for [`run_gate_changed`].
#[derive(Debug, Clone, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct GateOptions {
    pub no_cache: bool,
    pub release_check: bool,
    pub entropy: bool,
    pub max_loc: usize,
    pub max_cc: usize,
    pub max_params: usize,
    pub min_clone_stmts: usize,
    pub strict_dfa: bool,
}

/// Individual gate pass/fail flags matching Python `gate.py`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct GateChecks {
    pub secrets: bool,
    pub traps: bool,
    pub health_diff: bool,
    pub test_lock: bool,
    pub high_friction: bool,
}

/// Report emitted by `gate --changed --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateReport {
    pub ok: bool,
    pub mode: String,
    pub scanned_files: usize,
    pub gates: GateChecks,
    pub high_friction_matches: Vec<String>,
    pub violations: Vec<serde_json::Value>,
    pub next_action: String,
}

fn run_git_clean(root: &Path, args: &[&str]) -> Result<String, ScanError> {
    let mut cmd = Command::new("git");
    cmd.args(args).current_dir(root);
    for key in GIT_ENV_STRIP {
        cmd.env_remove(key);
    }
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_CONFIG") {
            cmd.env_remove(key);
        }
    }
    let output = cmd
        .output()
        .map_err(|e| ScanError::Io(format!("git {:?}: {e}", args.first().copied().unwrap_or(""))))?;
    if !output.status.success() {
        return Err(ScanError::Io(format!(
            "git failed (rc={}): {}",
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn has_git_marker(root: &Path) -> bool {
    root.ancestors().any(|dir| dir.join(".git").exists())
}

fn run_git_z_paths(root: &Path, args: &[&str]) -> Result<Vec<String>, ScanError> {
    let output = std::process::Command::new("git")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .current_dir(root)
        .args(args)
        .output()
        .map_err(|e| ScanError::Io(format!("git failed: {e}")))?;
    if !output.status.success() {
        return Err(ScanError::Io(format!(
            "git exited with {}",
            output.status.code().unwrap_or(-1)
        )));
    }
    Ok(output
        .stdout
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).replace('\\', "/"))
        .collect())
}

fn collect_changed_paths(root: &Path) -> Result<Vec<String>, ScanError> {
    if !has_git_marker(root) {
        return Ok(Vec::new());
    }
    let mut set = BTreeSet::new();
    for path in run_git_z_paths(root, &["diff", "--name-only", "-z", "HEAD"])? {
        let trimmed = path.trim().to_string();
        if !trimmed.is_empty() {
            set.insert(trimmed);
        }
    }
    for path in run_git_z_paths(root, &["ls-files", "--others", "--exclude-standard", "-z"])? {
        let trimmed = path.trim().to_string();
        if !trimmed.is_empty() {
            set.insert(trimmed);
        }
    }
    Ok(set.into_iter().collect())
}

fn next_gate_action(ok: bool, friction_matches: &[String]) -> String {
    if !ok {
        "Fix failing gate violations before submitting task review or completion.".to_string()
    } else if !friction_matches.is_empty() {
        "All hard gates passed; attach --evidence receipt for high-friction scope.".to_string()
    } else {
        "All gates passed; ready for task review/done.".to_string()
    }
}

fn is_py_rel(rel: &str) -> bool {
    Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("py") || e.eq_ignore_ascii_case("pyi"))
}

fn is_eligible_changed(root: &Path, rel: &str) -> bool {
    let Ok(parts) = validate_relative_path(rel) else {
        return false;
    };
    if has_sentinel_segment(&parts) {
        return false;
    }
    if parts
        .iter()
        .take(parts.len().saturating_sub(1))
        .any(|d| is_excluded_dir_name(d, &[]))
    {
        return false;
    }
    let full = root.join(rel);
    if !full.is_file()
        || is_reparse_or_junction(&full)
        || has_reparse_ancestor(&full, Some(root))
    {
        return false;
    }
    if let Some(parent) = full.parent() {
        if has_sentinel_ancestor(parent, Some(root)) {
            return false;
        }
    }
    true
}

fn load_active_traps(rig_dir: &Path) -> Result<(Vec<TrapDef>, Vec<PathBuf>), ScanError> {
    let traps_path = rig_dir.join("traps.json");
    if !traps_path.is_file() {
        return Ok((Vec::new(), Vec::new()));
    }
    let traps = load_promoted_traps_file(&traps_path)?;
    validate_linear_traps(&traps)?;
    Ok((traps, vec![traps_path]))
}

fn check_high_friction(rel_paths: &[String], ctx: Option<&TaskGateContext>) -> Vec<String> {
    let Some(c) = ctx else {
        return Vec::new();
    };
    let mut matches = Vec::new();
    for rel in rel_paths {
        if c.high_friction_globs.iter().any(|g| simple_glob_match(g, rel)) {
            matches.push(format!("glob:{rel}"));
        }
    }
    let task_tags: BTreeSet<String> = c.tags.iter().map(|t| t.trim().to_ascii_lowercase()).collect();
    let cfg_tags: BTreeSet<String> = c
        .high_friction_tags
        .iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .collect();
    for tag in task_tags.intersection(&cfg_tags) {
        matches.push(format!("tag:{tag}"));
    }
    matches
}

fn check_test_lock(rel_paths: &[String], ctx: Option<&TaskGateContext>) -> Vec<serde_json::Value> {
    let Some(c) = ctx else {
        return Vec::new();
    };
    let lock_tag = c.tags.iter().any(|t| t.eq_ignore_ascii_case("lock-tests"));
    if !c.enforce_test_lock && !lock_tag {
        return Vec::new();
    }
    let is_tester = c
        .archetype
        .as_deref()
        .is_some_and(|a| a.eq_ignore_ascii_case("unit_tester"));
    if is_tester {
        return Vec::new();
    }
    let mut viols = Vec::new();
    for rel in rel_paths {
        let locked = is_test_source_path(rel) || c.locked_tests.iter().any(|t| t == rel);
        if locked && c.task_id.is_some() {
            viols.push(serde_json::json!({
                "gate": "test_lock",
                "path": rel,
                "line": 1,
                "message": "Non-tester task modified locked test file",
            }));
        }
    }
    viols
}

fn check_health_diff(
    root: &Path,
    rel: &str,
    content: &str,
    opts: &HealthScanOptions,
) -> Vec<serde_json::Value> {
    let curr_units = measure_units(Path::new(rel), content);
    let breached = curr_units
        .iter()
        .any(|u| u.loc > opts.max_loc || u.cc > opts.max_cc || u.params > opts.max_params);
    if !breached {
        return Vec::new();
    }
    let base_text = run_git_clean(root, &["show", &format!("HEAD:{rel}")]).unwrap_or_default();
    let base_units = if base_text.is_empty() {
        Vec::new()
    } else {
        measure_units(Path::new(rel), &base_text)
    };
    let mut out = Vec::new();
    for u in &curr_units {
        let base = base_units.iter().find(|b| b.name == u.name);
        for v in evaluate_unit_ratchet(rel, u, base, opts) {
            out.push(serde_json::json!({
                "gate": "health_diff",
                "path": v.path,
                "line": 1,
                "message": format!("{} breached {} ({} > {})", v.unit, v.metric, v.after, v.limit),
            }));
        }
    }
    out
}

fn scan_file_content(
    rel: &str,
    content: &str,
    traps: &[TrapDef],
    entropy: bool,
) -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    let sec_hits: Vec<serde_json::Value> = scan_text_for_leaks(rel, content, entropy, &[])
        .into_iter()
        .map(|f| {
            serde_json::json!({
                "gate": "secrets",
                "path": f.path,
                "line": f.line,
                "message": f.description,
            })
        })
        .collect();
    let trap_hits: Vec<serde_json::Value> = scan_text_for_traps_linear(rel, content, traps)
        .into_iter()
        .map(|t| {
            serde_json::json!({
                "gate": "traps",
                "path": t.file,
                "line": t.line,
                "message": format!("{}: {}", t.trap_id, t.title),
            })
        })
        .collect();
    (sec_hits, trap_hits)
}

fn build_gate_report(
    scanned_files: usize,
    sec_viols: Vec<serde_json::Value>,
    trap_viols: Vec<serde_json::Value>,
    health_viols: Vec<serde_json::Value>,
    lock_viols: Vec<serde_json::Value>,
    friction_matches: Vec<String>,
) -> GateReport {
    let gates = GateChecks {
        secrets: sec_viols.is_empty(),
        traps: trap_viols.is_empty(),
        health_diff: health_viols.is_empty(),
        test_lock: lock_viols.is_empty(),
        high_friction: friction_matches.is_empty(),
    };
    let ok = gates.secrets && gates.traps && gates.health_diff && gates.test_lock;
    let mut violations = Vec::new();
    violations.extend(sec_viols);
    violations.extend(trap_viols);
    violations.extend(health_viols);
    violations.extend(lock_viols);
    let next_action = next_gate_action(ok, &friction_matches);
    GateReport {
        ok,
        mode: "changed".to_string(),
        scanned_files,
        gates,
        high_friction_matches: friction_matches,
        violations,
        next_action,
    }
}

fn clean_fast_report(ctx: Option<&TaskGateContext>) -> GateReport {
    let friction = check_high_friction(&[], ctx);
    build_gate_report(0, Vec::new(), Vec::new(), Vec::new(), Vec::new(), friction)
}

struct GateScanConfig<'a> {
    root: &'a Path,
    traps: &'a [TrapDef],
    opts: &'a GateOptions,
    health_opts: &'a HealthScanOptions,
}

fn default_health_opts(opts: &GateOptions) -> HealthScanOptions {
    HealthScanOptions {
        max_loc: if opts.max_loc == 0 { 60 } else { opts.max_loc },
        max_cc: if opts.max_cc == 0 { 15 } else { opts.max_cc },
        max_params: if opts.max_params == 0 { 6 } else { opts.max_params },
        min_clone_stmts: if opts.min_clone_stmts == 0 { 12 } else { opts.min_clone_stmts },
        ..HealthScanOptions::default()
    }
}

struct ScanAccum {
    scanned: usize,
    sec_viols: Vec<serde_json::Value>,
    trap_viols: Vec<serde_json::Value>,
    health_viols: Vec<serde_json::Value>,
}

const MAX_TREE_HASH_FILES: usize = 2_000;

fn hash_optional_git_file(hasher: &mut Sha256, tag: &str, path: &Path) {
    hasher.update(tag.as_bytes());
    if let Ok(bytes) = read_regular_nonlink_bytes(path, 8 * 1024 * 1024) {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    } else {
        hasher.update(0_u64.to_le_bytes());
    }
}

fn compute_repo_tree_state_hash(root: &Path) -> Option<String> {
    let git_dir = root.join(".git");
    let meta = std::fs::symlink_metadata(&git_dir).ok()?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return None;
    }
    let mut hasher = Sha256::new();
    let head_path = git_dir.join("HEAD");
    if let Ok(head_bytes) = read_regular_nonlink_bytes(&head_path, 4096) {
        hasher.update(b"HEAD:");
        hasher.update(&head_bytes);
        if let Some(ref_rel) = String::from_utf8_lossy(&head_bytes)
            .trim()
            .strip_prefix("ref: ")
        {
            hash_optional_git_file(&mut hasher, "REF:", &git_dir.join(ref_rel.trim()));
        }
    } else {
        return None;
    }
    hash_optional_git_file(&mut hasher, "PACKED:", &git_dir.join("packed-refs"));
    hash_optional_git_file(&mut hasher, "INDEX:", &git_dir.join("index"));
    let entries = walk_safe(
        root,
        &WalkOptions {
            stop_root: Some(root.to_path_buf()),
            ..WalkOptions::default()
        },
    )
    .ok()?;
    if entries.len() > MAX_TREE_HASH_FILES {
        return None;
    }
    for entry in entries {
        let Ok(m) = std::fs::symlink_metadata(&entry.path) else {
            return None;
        };
        let dur = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .unwrap_or_default();
        hasher.update(entry.rel_posix.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry.size_bytes.to_le_bytes());
        hasher.update(dur.as_secs().to_le_bytes());
        hasher.update(dur.subsec_nanos().to_le_bytes());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    Some(hex)
}

fn scan_eligible_files(
    cfg: &GateScanConfig<'_>,
    eligible: &[String],
    mut cache: crate::blob_cache::CacheMap,
    git_snap: Option<&GitChangedSnapshot>,
    cache_meta: (&Path, &str, &str, bool, bool),
) -> ScanAccum {
    let (cache_path, digest, version, bypass, snap_dirty) = cache_meta;
    let mut acc = ScanAccum {
        scanned: 0,
        sec_viols: Vec::new(),
        trap_viols: Vec::new(),
        health_viols: Vec::new(),
    };
    let mut dirty = snap_dirty;
    let mut seq = cache.values().map(|v| v.last_used).max().unwrap_or(0);
    for rel in eligible {
        let Ok(raw) = read_regular_nonlink_bytes(&cfg.root.join(rel), MAX_GATE_FILE_BYTES) else {
            continue;
        };
        acc.scanned += 1;
        let content = String::from_utf8_lossy(&raw);
        let sha = hash_blob_bytes(&raw);
        let hit = cache.get(rel).filter(|e| !bypass && e.sha256 == sha).cloned();
        let (f_sec, f_trap) = if let Some(entry) = hit {
            (entry.secrets, entry.traps)
        } else {
            let (s, t) = scan_file_content(rel, &content, cfg.traps, cfg.opts.entropy);
            if !bypass {
                seq += 1;
                touch_lru_entry(
                    &mut cache,
                    rel.clone(),
                    BlobCacheEntry {
                        last_used: seq,
                        sha256: sha,
                        secrets: s.clone(),
                        traps: t.clone(),
                    },
                    seq,
                    DEFAULT_MAX_ENTRIES,
                );
                dirty = true;
            }
            (s, t)
        };
        acc.sec_viols.extend(f_sec);
        acc.trap_viols.extend(f_trap);
        acc.health_viols.extend(check_health_diff(cfg.root, rel, &content, cfg.health_opts));
    }
    if dirty && !bypass {
        let _ = save_cache_with_git(cache_path, digest, version, &cache, git_snap);
    }
    acc
}

fn resolve_changed_paths(
    root: &Path,
    bypass: bool,
    cached_snap: Option<GitChangedSnapshot>,
) -> Result<(Vec<String>, Option<GitChangedSnapshot>, bool), ScanError> {
    if !bypass {
        if let Some(state_hash) = compute_repo_tree_state_hash(root) {
            if let Some(snap) = cached_snap {
                if snap.tree_state_hash == state_hash {
                    return Ok((snap.changed_paths.clone(), Some(snap), false));
                }
            }
            let changed = collect_changed_paths(root)?;
            let new_snap = GitChangedSnapshot {
                tree_state_hash: state_hash,
                changed_paths: changed.clone(),
            };
            return Ok((changed, Some(new_snap), true));
        }
    }
    let changed = collect_changed_paths(root)?;
    Ok((changed, None, false))
}

/// Run the five-gate incremental check over changed git files.
///
/// # Errors
/// Returns [`ScanError::NonlinearPattern`] or [`ScanError::PyAstParityUnverified`] before scanning.
pub fn run_gate_changed(
    root: &Path,
    rig_dir: &Path,
    ctx: Option<&TaskGateContext>,
    opts: &GateOptions,
) -> Result<GateReport, ScanError> {
    let (traps, trap_files) = load_active_traps(rig_dir)?;
    let bypass = is_cache_bypassed(opts.no_cache, opts.release_check);
    let cache_path = cache_file_path(rig_dir);
    let ent_flag = format!("secrets:entropy={}", u8::from(opts.entropy));
    let digest = compute_config_digest(rig_dir, &trap_files, &[], &[ent_flag.as_str(), "traps"]);
    let version = env!("CARGO_PKG_VERSION");
    let (cache, cached_snap) = if bypass {
        (std::collections::BTreeMap::new(), None)
    } else {
        load_cache_with_git(&cache_path, &digest, version)
    };
    let (changed, next_snap, snap_dirty) = resolve_changed_paths(root, bypass, cached_snap)?;
    let eligible: Vec<String> = changed
        .into_iter()
        .filter(|rel| is_eligible_changed(root, rel))
        .collect();
    if eligible.is_empty() {
        if snap_dirty && !bypass {
            let _ = save_cache_with_git(&cache_path, &digest, version, &cache, next_snap.as_ref());
        }
        return Ok(clean_fast_report(ctx));
    }
    if eligible.iter().any(|rel| is_py_rel(rel)) {
        return Err(ScanError::PyAstParityUnverified);
    }
    let health_opts = default_health_opts(opts);
    let scan_cfg = GateScanConfig {
        root,
        traps: &traps,
        opts,
        health_opts: &health_opts,
    };
    let meta = (cache_path.as_path(), digest.as_str(), version, bypass, snap_dirty);
    let acc = scan_eligible_files(&scan_cfg, &eligible, cache, next_snap.as_ref(), meta);
    let _ = DEFAULT_ENTROPY_THRESHOLD;
    let lock_viols = check_test_lock(&eligible, ctx);
    let friction = check_high_friction(&eligible, ctx);
    Ok(build_gate_report(
        acc.scanned,
        acc.sec_viols,
        acc.trap_viols,
        acc.health_viols,
        lock_viols,
        friction,
    ))
}

#[cfg(test)]
mod non_git_tests {
    use super::{run_gate_changed, GateOptions};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn non_git_directory_returns_clean_empty_report() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let root = std::env::temp_dir().join(format!("stigmerig-nongit-gate-{nanos}"));
        let rig = root.join(".stigmerig");
        assert!(std::fs::create_dir_all(&rig).is_ok());
        assert!(std::fs::write(rig.join("traps.json"), "{\"traps\":[]}").is_ok());
        let res = run_gate_changed(&root, &rig, None, &GateOptions::default());
        let _ = std::fs::remove_dir_all(&root);
        assert!(res.is_ok());
        if let Ok(report) = res {
            assert!(report.ok);
            assert_eq!(report.scanned_files, 0);
        }
    }
}
