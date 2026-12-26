//! Core-4 health scanner and Python fallback parity tests.

use std::fs;
use stigmerig_scan::health::{scan_health, HealthScanOptions};
use stigmerig_scan::ScanError;

fn make_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("stigmerig_health_{label}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

#[test]
fn emits_py_ast_parity_unverified_when_python_file_in_scope() {
    let dir = make_temp_dir("pyguard");
    let _ = fs::write(dir.join("mod.py"), "def f(x):\n    return x + 1\n");
    let res = scan_health(&dir, &HealthScanOptions::default());
    assert!(matches!(res, Err(ScanError::PyAstParityUnverified)));

    let shadow_res = scan_health(&dir, &HealthScanOptions {
        allow_py_shadow: true,
        ..HealthScanOptions::default()
    });
    assert!(shadow_res.is_ok_and(|r| r.ok && r.units_checked == 1));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn measures_go_units_deterministically_and_detects_violations() {
    let dir = make_temp_dir("go");
    let go_src = "\
package sample

func Small(a int) int {
\tif a > 0 {
\t\treturn a
\t}
\treturn 0
}

func TooManyParams(a, b, c, d, e, f, g int) int {
\treturn a + b + c + d + e + f + g
}
";
    let _ = fs::write(dir.join("sample.go"), go_src);
    let r1 = scan_health(&dir, &HealthScanOptions::default());
    let r2 = scan_health(&dir, &HealthScanOptions::default());
    assert!(r1.is_ok() && r2.is_ok());
    if let (Ok(a), Ok(b)) = (r1, r2) {
        assert!(!a.ok);
        assert_eq!(a.units_checked, 2);
        assert_eq!(a.max_unit_cc, 2);
        assert_eq!(a.violations.len(), 1);
        assert_eq!(a.violations, b.violations);
        if let Some(v) = a.violations.first() {
            assert_eq!(v.unit, "TooManyParams");
            assert_eq!(v.metric, "params");
            assert_eq!(v.after, 7);
            assert_eq!(v.limit, 6);
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn detects_cross_module_type2_clones_in_go() {
    let dir = make_temp_dir("clone");
    let body = "a := 1\nb := 2\nc := 3\nd := 4\ne := 5\nf := 6\ng := 7\nh := 8\ni := 9\nj := 10\nk := 11\nreturn a+b+c+d+e+f+g+h+i+j+k";
    let _ = fs::write(dir.join("a.go"), format!("package p\nfunc Foo() int {{\n{body}\n}}\n"));
    let _ = fs::write(dir.join("b.go"), format!("package p\nfunc Bar() int {{\n{}\n}}\n", body.replace("a :=", "x :=").replace("return a+", "return x+")));
    let res = scan_health(&dir, &HealthScanOptions::default());
    assert!(res.is_ok());
    if let Ok(r) = res {
        assert!(!r.ok);
        assert_eq!(r.clones.len(), 1);
    }
    let _ = fs::remove_dir_all(&dir);
}
