//! Parity tests for incremental git-blob `gate --changed` engine.

use std::fs;
use std::path::Path;
use std::process::Command;
use stigmerig_scan::gate::{run_gate_changed, GateOptions, TaskGateContext};
use stigmerig_scan::ScanError;

fn make_temp_repo(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("stigmerig_gate_{label}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(dir.join(".stigmerig")).is_ok());
    let _ = Command::new("git").args(["init", "-q"]).current_dir(&dir).status();
    let _ = Command::new("git").args(["config", "user.email", "t@t.local"]).current_dir(&dir).status();
    let _ = Command::new("git").args(["config", "user.name", "Tester"]).current_dir(&dir).status();
    let _ = fs::write(dir.join("main.go"), "package main\nfunc main() {}\n");
    let _ = Command::new("git").args(["add", "main.go"]).current_dir(&dir).status();
    let _ = Command::new("git").args(["commit", "-q", "-m", "init"]).current_dir(&dir).status();
    dir
}

fn write_traps(rig_dir: &Path, pat: &str) {
    let json = serde_json::json!({
        "traps": [{
            "id": "TRAP-TEST-1",
            "title": "Test trap",
            "domain": "go",
            "forbidden": "bad",
            "remediation": "Use good instead",
            "trigger_pattern": pat,
            "target_globs": ["*.go"],
            "match_mode": "line",
            "status": "promoted"
        }]
    });
    let _ = fs::write(rig_dir.join("traps.json"), serde_json::to_string(&json).unwrap_or_default());
}

#[test]
fn passes_clean_go_change_and_populates_blob_cache() {
    let repo = make_temp_repo("clean");
    let rig = repo.join(".stigmerig");
    write_traps(&rig, r"FORBIDDEN_CALL");
    let _ = fs::write(repo.join("main.go"), "package main\n// changed\nfunc main() {}\n");

    let r1 = run_gate_changed(&repo, &rig, None, &GateOptions::default());
    assert!(r1.is_ok());
    if let Ok(rep) = r1 {
        assert!(rep.ok);
        assert_eq!(rep.mode, "changed");
        assert_eq!(rep.scanned_files, 1);
        assert!(rep.gates.secrets && rep.gates.traps && rep.gates.health_diff && rep.gates.test_lock);
    }
    assert!(rig.join("cache/gate_blobs_v1.json").is_file());

    let r2 = run_gate_changed(&repo, &rig, None, &GateOptions::default());
    assert!(r2.is_ok_and(|rep| rep.ok && rep.scanned_files == 1));
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn emits_nonlinear_and_py_fallback_before_scanning() {
    let repo = make_temp_repo("fallback");
    let rig = repo.join(".stigmerig");
    write_traps(&rig, r"(?!ok)bad");
    let _ = fs::write(repo.join("main.go"), "package main\nfunc main() { /* bad */ }\n");
    let r_trap = run_gate_changed(&repo, &rig, None, &GateOptions::default());
    assert!(matches!(r_trap, Err(ScanError::NonlinearPattern { .. })));

    write_traps(&rig, r"FORBIDDEN_CALL");
    let _ = fs::write(repo.join("app.py"), "def f():\n    return 1\n");
    let r_py = run_gate_changed(&repo, &rig, None, &GateOptions::default());
    assert!(matches!(r_py, Err(ScanError::PyAstParityUnverified)));
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn blocks_trap_violation_and_reports_high_friction() {
    let repo = make_temp_repo("blocked");
    let rig = repo.join(".stigmerig");
    write_traps(&rig, r"FORBIDDEN_CALL");
    let _ = fs::write(repo.join("main.go"), "package main\nfunc main() { FORBIDDEN_CALL() }\n");
    let ctx = TaskGateContext {
        task_id: Some("TSK-1".to_string()),
        tags: vec!["security".to_string()],
        high_friction_tags: vec!["security".to_string()],
        ..TaskGateContext::default()
    };
    let res = run_gate_changed(&repo, &rig, Some(&ctx), &GateOptions::default());
    assert!(res.is_ok());
    if let Ok(rep) = res {
        assert!(!rep.ok);
        assert!(!rep.gates.traps);
        assert!(!rep.gates.high_friction);
        assert!(rep.high_friction_matches.contains(&"tag:security".to_string()));
    }
    let _ = fs::remove_dir_all(&repo);
}
