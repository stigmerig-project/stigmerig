//! Smoke tests for the five native `stigmerig-scan` subcommands and exit-2 fallback codes.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_stigmerig-cli")
}

fn run_cli(args: &[String]) -> (Option<i32>, String, String) {
    let out = Command::new(bin_path()).args(args).output();
    match out {
        Ok(o) => (
            o.status.code(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        ),
        Err(e) => (None, String::new(), e.to_string()),
    }
}

fn make_temp_repo(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("stigmerig_cli_smoke_{label}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(dir.join(".stigmerig")).is_ok());
    assert!(fs::create_dir_all(dir.join("go_pkg")).is_ok());
    let _ = fs::write(dir.join("go_pkg/sample.go"), "package go_pkg\nfunc Ok() int { return 1 }\n");
    let _ = fs::write(dir.join("clean.py"), "def ok():\n    return 1\n");
    let _ = fs::write(
        dir.join(".stigmerig/traps.json"),
        r#"{"traps":[{"id":"T1","title":"No bad","domain":"go","forbidden":"BAD","remediation":"Use GOOD instead","trigger_pattern":"\\bBAD\\b","target_globs":["*.go"],"match_mode":"line","status":"promoted"}]}"#,
    );
    let _ = Command::new("git").args(["init", "-q"]).current_dir(&dir).status();
    let _ = Command::new("git").args(["config", "user.email", "t@t.local"]).current_dir(&dir).status();
    let _ = Command::new("git").args(["config", "user.name", "Tester"]).current_dir(&dir).status();
    let _ = Command::new("git").args(["add", "."]).current_dir(&dir).status();
    let _ = Command::new("git").args(["commit", "-q", "-m", "init"]).current_dir(&dir).status();
    dir
}

#[test]
fn five_scan_subcommands_emit_json_and_exit_codes() {
    let repo = make_temp_repo("five");
    let rig = repo.join(".stigmerig").to_string_lossy().into_owned();
    let go_pkg = repo.join("go_pkg").to_string_lossy().into_owned();
    let root = repo.to_string_lossy().into_owned();

    let (code, out, err) = run_cli(&["--rig-dir".into(), rig.clone(), "traps".into(), "scan".into(), "--root".into(), go_pkg.clone(), "--json".into()]);
    assert_eq!(code, Some(0), "traps out={out} err={err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    assert_eq!(v.get("ok"), Some(&serde_json::json!(true)));

    let (code, out, err) = run_cli(&["--rig-dir".into(), rig.clone(), "secrets".into(), "scan".into(), "--root".into(), go_pkg.clone(), "--entropy".into(), "--json".into()]);
    assert_eq!(code, Some(0), "secrets out={out} err={err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    assert_eq!(v.get("scanned_files"), Some(&serde_json::json!(1)));

    let (code, out, err) = run_cli(&["--rig-dir".into(), rig.clone(), "health".into(), "scan".into(), "--root".into(), go_pkg.clone(), "--json".into()]);
    assert_eq!(code, Some(0), "health go out={out} err={err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    assert_eq!(v.get("units_checked"), Some(&serde_json::json!(1)));

    let (code, out, err) = run_cli(&["--rig-dir".into(), rig.clone(), "health".into(), "scan".into(), "--root".into(), root.clone(), "--json".into()]);
    assert_eq!(code, Some(2), "health py out={out} err={err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    assert_eq!(v.get("code"), Some(&serde_json::json!("PY_AST_PARITY_UNVERIFIED")));

    let (code, out, err) = run_cli(&["--rig-dir".into(), rig.clone(), "health".into(), "topology".into(), "--root".into(), root, "--fail-on-cycles".into(), "--json".into()]);
    assert_eq!(code, Some(0), "topo out={out} err={err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    assert!(v.get("component_balance_gini").is_some());

    let _ = fs::write(repo.join("go_pkg/sample.go"), "package go_pkg\n// edit\nfunc Ok() int { return 1 }\n");
    let (code, out, err) = run_cli(&["--rig-dir".into(), rig.clone(), "gate".into(), "--changed".into(), "--json".into()]);
    assert_eq!(code, Some(0), "gate out={out} err={err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    assert_eq!(v.get("mode"), Some(&serde_json::json!("changed")));

    let _ = fs::write(repo.join(".stigmerig/traps.json"), r#"{"traps":[{"id":"T-NL","trigger_pattern":"(?!ok)bad","status":"promoted"}]}"#);
    let (code, out, err) = run_cli(&["--rig-dir".into(), rig, "traps".into(), "scan".into(), "--root".into(), go_pkg, "--json".into()]);
    assert_eq!(code, Some(2), "nl out={out} err={err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap_or_default();
    assert_eq!(v.get("code"), Some(&serde_json::json!("TRAP_NONLINEAR_PATTERN")));

    let _ = fs::remove_dir_all(&repo);
}
