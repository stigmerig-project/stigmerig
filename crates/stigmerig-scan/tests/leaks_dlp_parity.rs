//! DLP parity tests for secret patterns, Shannon entropy, redaction, and file cap.

use std::fs;
use stigmerig_scan::leaks::{scan_leaks, shannon_entropy, LeaksScanOptions};

fn make_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("stigmerig_leaks_{label}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

#[test]
fn detects_secret_pattern_without_echoing_raw_secret() {
    let dir = make_temp_dir("redact");
    let fake_key = format!("sk-{}", "AbCdEfGhIjKlMnOpQrStUvWxYz123456");
    let _ = fs::write(dir.join("cfg.py"), format!("KEY = '{fake_key}'\n"));
    let report = scan_leaks(&dir, &LeaksScanOptions::default());
    assert!(report.is_ok());
    if let Ok(r) = report {
        assert!(!r.ok);
        assert_eq!(r.findings.len(), 1);
        let serialized = serde_json::to_string(&r).unwrap_or_default();
        assert!(!serialized.contains(&fake_key));
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn enforces_entropy_threshold_and_skips_placeholders_sha256_and_comments() {
    let dir = make_temp_dir("entropy");
    let high_ent = "aB3xK9mP2qR7vL4zW8nJ5cF1hG6yD0";
    assert!(shannon_entropy(high_ent) >= 4.5);
    let sha256 = "6cc02d1948cd622cf62353abc4c54c18c354451b846f89b02b0eafe5d8b33acc";
    let content = format!(
        "# token = '{high_ent}'\n\
         digest = '{sha256}'\n\
         api_key = 'dummy_{high_ent}'\n\
         secret = '{high_ent}'\n"
    );
    let _ = fs::write(dir.join("s.py"), content);
    let report = scan_leaks(&dir, &LeaksScanOptions {
        entropy: true,
        ..LeaksScanOptions::default()
    });
    assert!(report.is_ok());
    if let Ok(r) = report {
        assert!(!r.ok);
        assert_eq!(r.findings.len(), 1);
        if let Some(f) = r.findings.first() {
            assert_eq!(f.line, 4);
            assert_eq!(f.source.as_deref(), Some("entropy"));
            assert!(f.entropy.is_some_and(|h| h >= 4.5));
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn aborts_with_max_files_exceeded_schema() {
    let dir = make_temp_dir("cap");
    for idx in 0..4 {
        let _ = fs::write(dir.join(format!("f{idx}.go")), "package p\n");
    }
    let report = scan_leaks(&dir, &LeaksScanOptions {
        max_files: Some(2),
        ..LeaksScanOptions::default()
    });
    assert!(report.is_ok());
    if let Ok(r) = report {
        assert!(!r.ok);
        assert_eq!(r.aborted_reason.as_deref(), Some("max_files_exceeded"));
        assert_eq!(r.max_files, Some(2));
        assert_eq!(r.findings.len(), 0);
    }
    let _ = fs::remove_dir_all(&dir);
}
