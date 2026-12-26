//! Content-addressed per-file gate blob cache with atomic writes.
//!
//! Mirrors `src/stigmerig/gate_blob_cache.py`.

use crate::safe_walk::{has_reparse_ancestor, is_reparse_or_junction, read_regular_nonlink_bytes};
use crate::ScanError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;
use stigmerig_domain::sanitize::redact_sentinel_or_marker_path;

/// Cache schema version matching Python `gate_blob_cache.py`.
pub const CACHE_SCHEMA_VERSION: u32 = 1;
/// Default LRU entry cap.
pub const DEFAULT_MAX_ENTRIES: usize = 10_000;
/// Maximum accepted cache file size (`16 MiB`).
pub const MAX_CACHE_BYTES: usize = 16 * 1024 * 1024;
/// Relative cache path inside `.stigmerig/`.
pub const CACHE_REL_PATH: &str = "cache/gate_blobs_v1.json";

/// Cached scan verdicts for one content blob digest.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct BlobCacheEntry {
    #[serde(default)]
    pub last_used: u64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub secrets: Vec<serde_json::Value>,
    #[serde(default)]
    pub traps: Vec<serde_json::Value>,
}

/// Cached git changed-file list keyed by pure-Rust repository tree state digest.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GitChangedSnapshot {
    pub tree_state_hash: String,
    pub changed_paths: Vec<String>,
}

/// Map from cache key (relative POSIX path or blob digest) to cached scan results.
pub type CacheMap = BTreeMap<String, BlobCacheEntry>;

#[derive(Debug, Serialize, Deserialize)]
struct BlobCachePayload {
    schema_version: u32,
    config_digest: String,
    tool_version: String,
    entries: CacheMap,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    git_snapshot: Option<GitChangedSnapshot>,
}

/// Return default cache file path `<rig_dir>/cache/gate_blobs_v1.json`.
#[must_use]
pub fn cache_file_path(rig_dir: &Path) -> PathBuf {
    rig_dir.join("cache").join("gate_blobs_v1.json")
}

/// Return `true` when caching must be bypassed (`CI` env, `no_cache`, or `release_check`).
#[must_use]
pub fn is_cache_bypassed(no_cache: bool, release_check: bool) -> bool {
    if no_cache || release_check {
        return true;
    }
    std::env::var("CI").is_ok_and(|v| !v.trim().is_empty())
}

/// Return lowercase SHA-256 hex digest of raw bytes.
#[must_use]
pub fn hash_blob_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn update_hasher_field(hasher: &mut Sha256, tag: &str, payload: &[u8]) {
    let tag_bytes = tag.as_bytes();
    hasher.update(format!("{}:", tag_bytes.len()).as_bytes());
    hasher.update(tag_bytes);
    hasher.update(format!("{}:", payload.len()).as_bytes());
    hasher.update(payload);
}

fn update_hasher_file(hasher: &mut Sha256, section: &str, path: &Path) {
    let norm = path.to_string_lossy().replace('\\', "/");
    update_hasher_field(hasher, &format!("{section}:path"), norm.as_bytes());
    if is_reparse_or_junction(path) || has_reparse_ancestor(path, None) {
        update_hasher_field(hasher, &format!("{section}:state"), b"<reparse>");
        return;
    }
    match read_regular_nonlink_bytes(path, MAX_CACHE_BYTES) {
        Ok(data) => {
            let digest = hash_blob_bytes(&data);
            update_hasher_field(hasher, &format!("{section}:sha256"), digest.as_bytes());
        }
        Err(_) => update_hasher_field(hasher, &format!("{section}:state"), b"<missing>"),
    }
}

/// Compute length-prefixed SHA-256 config digest over `rig.json`, traps, baselines, and scanners.
#[must_use]
pub fn compute_config_digest(
    rig_dir: &Path,
    trap_files: &[PathBuf],
    baseline_files: &[PathBuf],
    scanners: &[&str],
) -> String {
    let mut hasher = Sha256::new();
    update_hasher_file(&mut hasher, "rig", &rig_dir.join("rig.json"));
    let mut sorted_traps: Vec<&PathBuf> = trap_files.iter().collect();
    sorted_traps.sort();
    for p in sorted_traps {
        update_hasher_file(&mut hasher, "trap", p);
    }
    let mut sorted_baselines: Vec<&PathBuf> = baseline_files.iter().collect();
    sorted_baselines.sort();
    for p in sorted_baselines {
        update_hasher_file(&mut hasher, "baseline", p);
    }
    let mut sorted_scanners: Vec<&str> = scanners.to_vec();
    sorted_scanners.sort_unstable();
    for s in sorted_scanners {
        update_hasher_field(&mut hasher, "scanner", s.as_bytes());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn is_valid_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Insert or refresh `key` with timestamp `now_seq`, evicting oldest entries past `max_entries`.
pub fn touch_lru_entry(
    entries: &mut CacheMap,
    key: String,
    mut entry: BlobCacheEntry,
    now_seq: u64,
    max_entries: usize,
) {
    if max_entries == 0 {
        entries.clear();
        return;
    }
    entry.last_used = now_seq;
    entries.insert(key, entry);
    while entries.len() > max_entries {
        let oldest_key = entries
            .iter()
            .min_by_key(|(k, v)| (v.last_used, k.as_str()))
            .map(|(k, _)| k.clone());
        match oldest_key {
            Some(k) => {
                entries.remove(&k);
            }
            None => break,
        }
    }
}

/// Load blob cache and optional git changed-path snapshot from `path`.
#[must_use]
pub fn load_cache_with_git(
    path: &Path,
    digest: &str,
    version: &str,
) -> (CacheMap, Option<GitChangedSnapshot>) {
    let Some(parent) = path.parent() else {
        return (CacheMap::new(), None);
    };
    if is_reparse_or_junction(path)
        || is_reparse_or_junction(parent)
        || has_reparse_ancestor(parent, None)
    {
        return (CacheMap::new(), None);
    }
    let Ok(raw) = read_regular_nonlink_bytes(path, MAX_CACHE_BYTES) else {
        return (CacheMap::new(), None);
    };
    let Ok(payload) = serde_json::from_slice::<BlobCachePayload>(&raw) else {
        return (CacheMap::new(), None);
    };
    if payload.schema_version != CACHE_SCHEMA_VERSION
        || payload.config_digest != digest
        || payload.tool_version != version
    {
        return (CacheMap::new(), None);
    }
    let all_valid = payload
        .entries
        .iter()
        .all(|(k, v)| !k.is_empty() && (v.sha256.is_empty() || is_valid_hex64(&v.sha256)));
    if !all_valid {
        return (CacheMap::new(), None);
    }
    (payload.entries, payload.git_snapshot)
}

/// Load blob cache from `path`, returning an empty map on missing, corrupt, reparse, or stale state.
#[must_use]
pub fn load_cache(path: &Path, digest: &str, version: &str) -> CacheMap {
    load_cache_with_git(path, digest, version).0
}

fn replace_with_windows_retry(tmp_path: &Path, dest: &Path) -> Result<(), ScanError> {
    let redacted = redact_sentinel_or_marker_path(&dest.to_string_lossy());
    for attempt in 0_u8..8 {
        match std::fs::rename(tmp_path, dest) {
            Ok(()) => return Ok(()),
            Err(err) => {
                if !cfg!(windows) || attempt == 7 {
                    return Err(ScanError::Io(format!("replace {redacted}: {err}")));
                }
                std::thread::sleep(Duration::from_millis(u64::from(attempt + 1) * 10));
            }
        }
    }
    Err(ScanError::Io(format!("replace {redacted}: retries exhausted")))
}

/// Atomically persist blob cache entries and optional git snapshot to `path`.
///
/// # Errors
/// Returns [`ScanError`] if the destination is unsafe or cannot be replaced.
pub fn save_cache_with_git(
    path: &Path,
    digest: &str,
    version: &str,
    entries: &CacheMap,
    git_snapshot: Option<&GitChangedSnapshot>,
) -> Result<(), ScanError> {
    let redacted = redact_sentinel_or_marker_path(&path.to_string_lossy());
    let Some(parent) = path.parent() else {
        return Err(ScanError::UnsafePath(redacted));
    };
    if is_reparse_or_junction(path)
        || is_reparse_or_junction(parent)
        || has_reparse_ancestor(parent, None)
    {
        return Err(ScanError::UnsafePath(redacted));
    }
    std::fs::create_dir_all(parent)
        .map_err(|e| ScanError::Io(format!("mkdir {redacted}: {e}")))?;
    if is_reparse_or_junction(parent) || is_reparse_or_junction(path) {
        return Err(ScanError::UnsafePath(redacted));
    }
    let payload = BlobCachePayload {
        schema_version: CACHE_SCHEMA_VERSION,
        config_digest: digest.to_string(),
        tool_version: version.to_string(),
        entries: entries.clone(),
        git_snapshot: git_snapshot.cloned(),
    };
    let raw = serde_json::to_vec(&payload)
        .map_err(|e| ScanError::Config(format!("serialize cache: {e}")))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let tmp_path = parent.join(format!(".gate_blobs_{}_{nanos}.tmp", std::process::id()));
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(&raw)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ScanError::Io(format!("write tmp {redacted}: {err}")));
    }
    if let Err(err) = replace_with_windows_retry(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Atomically persist blob cache entries to `path`.
///
/// # Errors
/// Returns [`ScanError`] if the destination is unsafe or cannot be replaced.
pub fn save_cache(
    path: &Path,
    digest: &str,
    version: &str,
    entries: &CacheMap,
) -> Result<(), ScanError> {
    save_cache_with_git(path, digest, version, entries, None)
}
