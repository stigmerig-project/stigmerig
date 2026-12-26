//! Integration tests for reparse safety, traversal rejection, and Personal Airgap Sentinel.

use std::fs;
use std::path::Path;
use stigmerig_scan::safe_walk::{
    read_regular_nonlink_bytes, validate_relative_path, walk_safe, WalkOptions,
};

fn make_temp_dir(label: &str) -> std::path::PathBuf {
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("stigmerig_safe_walk_{label}_{pid}_{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

#[test]
fn rejects_traversal_nul_absolute_and_drive_prefixes() {
    assert!(validate_relative_path("../escape.txt").is_err());
    assert!(validate_relative_path("a/../b.txt").is_err());
    assert!(validate_relative_path("/etc/passwd").is_err());
    assert!(validate_relative_path("\\windows\\system32").is_err());
    assert!(validate_relative_path("C:\\secret.txt").is_err());
    assert!(validate_relative_path("ok\0bad.txt").is_err());
    assert!(validate_relative_path("").is_err());
    assert_eq!(
        validate_relative_path("src/sub/main.rs").ok(),
        Some(vec!["src".to_string(), "sub".to_string(), "main.rs".to_string()])
    );
}

#[test]
fn prunes_excluded_and_sentinel_dirs_case_insensitively() {
    let root = make_temp_dir("airgap");
    let _ = fs::create_dir_all(root.join("src"));
    let _ = fs::create_dir_all(root.join("Restricted"));
    let _ = fs::create_dir_all(root.join("PERSONAL"));
    let _ = fs::create_dir_all(root.join(".stigmerig"));
    let _ = fs::create_dir_all(root.join(".worktrees/task-1"));
    let _ = fs::create_dir_all(root.join("vault/sub"));
    let _ = fs::write(root.join("src/ok.go"), "package main\n");
    let _ = fs::write(root.join("Restricted/secret.txt"), "nope");
    let _ = fs::write(root.join("PERSONAL/diary.md"), "nope");
    let _ = fs::write(root.join(".stigmerig/rig.json"), "{}");
    let _ = fs::write(root.join(".worktrees/task-1/x.rs"), "fn main() {}");
    let _ = fs::write(root.join("vault/do_not_read_unless_requested.md"), "sentinel");
    let _ = fs::write(root.join("vault/sub/hidden.txt"), "must not appear");

    let entries = walk_safe(&root, &WalkOptions::default());
    assert!(entries.is_ok());
    let rels: Vec<String> = entries
        .map_or_default(|v| v.into_iter().map(|e| e.rel_posix).collect());
    assert_eq!(rels, vec!["src/ok.go".to_string()]);

    let sentinel_sub = walk_safe(&root.join("vault/sub"), &WalkOptions {
        stop_root: Some(root.clone()),
        ..WalkOptions::default()
    });
    assert!(sentinel_sub.is_err());
    if let Err(err) = sentinel_sub {
        assert!(err.to_string().contains("[REDACTED_SENTINEL_PATH]"));
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn reads_regular_file_and_enforces_size_cap() {
    let root = make_temp_dir("readcap");
    let file = root.join("data.txt");
    let _ = fs::write(&file, "hello world");
    let bytes = read_regular_nonlink_bytes(&file, 64);
    assert_eq!(bytes.ok(), Some(b"hello world".to_vec()));
    assert!(read_regular_nonlink_bytes(&file, 5).is_err());
    let _ = fs::remove_dir_all(&root);
}

#[cfg(windows)]
#[test]
fn refuses_windows_ntfs_junction() {
    let root = make_temp_dir("junction");
    let real_dir = root.join("real");
    let link_dir = root.join("junc");
    let _ = fs::create_dir_all(&real_dir);
    let _ = fs::write(real_dir.join("inside.txt"), "secret");
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J", &link_dir.to_string_lossy(), &real_dir.to_string_lossy()])
        .output();
    if status.is_ok_and(|o| o.status.success()) {
        let walked = walk_safe(&root, &WalkOptions::default());
        assert!(walked.is_ok());
        let rels: Vec<String> = walked
            .map_or_default(|v| v.into_iter().map(|e| e.rel_posix).collect());
        assert_eq!(rels, vec!["real/inside.txt".to_string()]);
        assert!(walk_safe(&link_dir, &WalkOptions::default()).is_err());
        let _ = fs::remove_dir(&link_dir);
    }
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn refuses_posix_symlink_file_and_dir() {
    let root = make_temp_dir("symlink");
    let real_file = root.join("real.txt");
    let sym_file = root.join("link.txt");
    let _ = fs::write(&real_file, "ok");
    let _ = std::os::unix::fs::symlink(&real_file, &sym_file);
    assert!(read_regular_nonlink_bytes(&sym_file, 1024).is_err());
    let walked = walk_safe(&root, &WalkOptions::default());
    let rels: Vec<String> = walked
        .map_or_default(|v| v.into_iter().map(|e| e.rel_posix).collect());
    assert_eq!(rels, vec!["real.txt".to_string()]);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn nonexistent_root_returns_error() {
    let res = walk_safe(Path::new("nonexistent_stigmerig_dir_xyz"), &WalkOptions::default());
    assert!(res.is_err());
}
