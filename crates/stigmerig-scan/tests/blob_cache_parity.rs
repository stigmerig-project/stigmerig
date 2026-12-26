//! Parity tests for content-addressed gate blob cache.

use std::fs;
use stigmerig_scan::blob_cache::{
    compute_config_digest, hash_blob_bytes, is_cache_bypassed, load_cache, save_cache,
    touch_lru_entry, BlobCacheEntry, CacheMap,
};

fn make_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("stigmerig_blob_cache_{label}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

#[test]
fn round_trips_and_invalidates_on_digest_or_version_mismatch() {
    let dir = make_temp_dir("roundtrip");
    let cache_path = dir.join("cache/gate_blobs_v1.json");
    let digest = compute_config_digest(&dir, &[], &[], &["secrets", "traps"]);
    let mut entries = CacheMap::new();
    let sha = hash_blob_bytes(b"package main\n");
    touch_lru_entry(
        &mut entries,
        "a.go".to_string(),
        BlobCacheEntry {
            last_used: 0,
            sha256: sha.clone(),
            secrets: Vec::new(),
            traps: Vec::new(),
        },
        1,
        10_000,
    );
    assert!(save_cache(&cache_path, &digest, "0.19.0", &entries).is_ok());
    let loaded = load_cache(&cache_path, &digest, "0.19.0");
    assert_eq!(loaded.get("a.go").map(|e| e.sha256.as_str()), Some(sha.as_str()));
    assert!(load_cache(&cache_path, "deadbeef", "0.19.0").is_empty());
    assert!(load_cache(&cache_path, &digest, "0.20.0").is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn corrupt_cache_falls_back_to_empty_and_lru_evicts_oldest() {
    let dir = make_temp_dir("corrupt");
    let cache_path = dir.join("gate_blobs_v1.json");
    let _ = fs::write(&cache_path, "{not valid json");
    assert!(load_cache(&cache_path, "abc", "0.19.0").is_empty());

    let mut map = CacheMap::new();
    let sha = hash_blob_bytes(b"x");
    for idx in 1_u64..=5 {
        touch_lru_entry(
            &mut map,
            format!("f{idx}.go"),
            BlobCacheEntry {
                sha256: sha.clone(),
                ..BlobCacheEntry::default()
            },
            idx,
            3,
        );
    }
    assert_eq!(map.len(), 3);
    assert!(!map.contains_key("f1.go"));
    assert!(!map.contains_key("f2.go"));
    assert!(map.contains_key("f5.go"));
    assert!(is_cache_bypassed(true, false));
    assert!(is_cache_bypassed(false, true));
    let _ = fs::remove_dir_all(&dir);
}
