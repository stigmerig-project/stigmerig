//! `ReDoS` immunity, non-linear trap rejection, and schema parity tests for `traps`.

use std::fs;
use std::time::Instant;
use stigmerig_scan::traps::{scan_traps, validate_linear_traps, TrapDef, TrapScanOptions};
use stigmerig_scan::ScanError;

fn make_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("stigmerig_traps_{label}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

#[test]
fn rejects_nonlinear_lookahead_and_backreference_traps() {
    let traps = vec![
        TrapDef {
            trap_id: "TRAP-PY-001".to_string(),
            trigger_pattern: r"(?!safe)bad".to_string(),
            ..TrapDef::default()
        },
        TrapDef {
            trap_id: "TRAP-BACKREF".to_string(),
            trigger_pattern: r"(\w+)\s+\1".to_string(),
            ..TrapDef::default()
        },
        TrapDef {
            trap_id: "TRAP-OK".to_string(),
            trigger_pattern: r"FORBIDDEN_TOKEN".to_string(),
            ..TrapDef::default()
        },
    ];
    let res = validate_linear_traps(&traps);
    match res {
        Err(ScanError::NonlinearPattern { nonlinear_trap_ids }) => {
            assert_eq!(nonlinear_trap_ids, vec!["TRAP-BACKREF", "TRAP-PY-001"]);
        }
        other => panic!("expected NonlinearPattern, got {other:?}"),
    }
}

#[test]
fn pathological_nested_quantifiers_finish_under_5ms_on_100kb() {
    let dir = make_temp_dir("redos");
    let payload = format!("{}!", "a".repeat(100_000));
    let _ = fs::write(dir.join("input.txt"), &payload);
    let patterns = ["(a+)+$", "([a-zA-Z]+)*$", "(a|aa)+$"];
    for (idx, pat) in patterns.iter().enumerate() {
        let traps = vec![TrapDef {
            trap_id: format!("TRAP-REDOS-{idx}"),
            title: "ReDoS test".to_string(),
            domain: "security".to_string(),
            forbidden: "backtrack".to_string(),
            remediation: "Use linear DFA regex engine".to_string(),
            trigger_pattern: (*pat).to_string(),
            match_mode: "line".to_string(),
            ..TrapDef::default()
        }];
        let opts = TrapScanOptions {
            stop_root: Some(dir.clone()),
            ..TrapScanOptions::default()
        };
        let _warmup = scan_traps(&dir, &traps, &opts);
        let t0 = Instant::now();
        let report = scan_traps(&dir, &traps, &opts);
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(report.is_ok(), "scan failed for {pat}");
        if !cfg!(debug_assertions) {
            assert!(
                elapsed_ms < 5.0,
                "pattern {pat} exceeded 5ms budget in release: {elapsed_ms:.3}ms"
            );
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scans_linear_trap_and_emits_exact_schema_fields() {
    let dir = make_temp_dir("linear");
    let _ = fs::write(dir.join("app.go"), "package app\n// badcall()\nfunc f() { badcall() }\n");
    let traps = vec![TrapDef {
        trap_id: "TRAP-GO-001".to_string(),
        title: "Avoid badcall".to_string(),
        domain: "go".to_string(),
        forbidden: "badcall()".to_string(),
        remediation: "Use safecall() instead".to_string(),
        trigger_pattern: r"\bbadcall\(\)".to_string(),
        target_globs: vec!["*.go".to_string()],
        ignore_comments: true,
        match_mode: "line".to_string(),
        ..TrapDef::default()
    }];
    let report = scan_traps(&dir, &traps, &TrapScanOptions {
        registry: "test.json".to_string(),
        registries: vec!["test.json".to_string()],
        ..TrapScanOptions::default()
    });
    assert!(report.is_ok());
    if let Ok(r) = report {
        assert!(!r.ok);
        assert_eq!(r.active_traps, 1);
        assert_eq!(r.scanned_files, 1);
        assert_eq!(r.violations.len(), 1);
        if let Some(v) = r.violations.first() {
            assert_eq!(v.trap_id, "TRAP-GO-001");
            assert_eq!(v.line, 3);
            assert_eq!(v.file, "app.go");
        }
    }
    let _ = fs::remove_dir_all(&dir);
}
