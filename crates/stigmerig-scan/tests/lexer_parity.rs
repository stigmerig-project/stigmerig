//! Parity tests for polyglot comment, string, and Rust `#[cfg(test)]` masking.

use std::path::Path;
use stigmerig_scan::lexer::{mask_comments_only, mask_rust_cfg_test_blocks, mask_source};

#[test]
fn preserves_byte_len_and_newlines_across_languages() {
    let cases = [
        ("a.rs", "fn f() {\n    let s = r#\"/* keep */\"#; // comment\n}\n"),
        ("a.py", "x = \"\"\"# not comment\nline2\"\"\" # comment\ny = 1\n"),
        ("a.ts", "const a = `hello\n// inside`; /* block\ncomment */\nconst b = 1;\n"),
        ("a.go", "package p\n// line\nvar s = `raw\nbacktick`\n"),
    ];
    for (file, src) in cases {
        let view = mask_source(Path::new(file), src);
        assert_eq!(view.masked.len(), src.len(), "byte len mismatch for {file}");
        assert_eq!(
            view.masked.matches('\n').count(),
            src.matches('\n').count(),
            "newline count mismatch for {file}"
        );
    }
}

#[test]
fn masks_rust_cfg_test_and_raw_byte_c_strings() {
    let src = "\
fn prod() -> &'static str {
    let b = br#\"foo { bar }\"#;
    let c = c\"hello\";
    let _ = (b, c);
    \"ok\"
}

#[cfg(test)]
mod tests {
    #[test]
    fn bad() {
        let x = Some(1).unwrap();
        assert_eq!(x, 1);
    }
}
";
    let no_cfg = mask_rust_cfg_test_blocks(src);
    assert_eq!(no_cfg.len(), src.len());
    assert!(no_cfg.contains("fn prod()"));
    assert!(!no_cfg.contains("unwrap()"));

    let view = mask_source(Path::new("lib.rs"), src);
    assert!(!view.masked.contains("foo { bar }"));
    assert!(!view.masked.contains("hello"));
    assert!(!view.masked.contains("unwrap()"));
    assert!(view.masked.contains("fn prod()"));
}

#[test]
fn masks_cfg_all_test_and_keeps_strings_in_comments_only_mode() {
    let src = "#[cfg(all(unix, test))]\nfn helper() { let _ = 1; }\nfn main() { let s = \"// keep\"; /* drop */ }\n";
    let masked = mask_comments_only(Path::new("x.rs"), src, true);
    assert_eq!(masked.len(), src.len());
    assert!(!masked.contains("helper"));
    assert!(masked.contains("\"// keep\""));
    assert!(!masked.contains("drop"));
}

#[test]
fn masks_python_comments_without_breaking_raw_strings() {
    let src = "s = r'hello # world'\n# real comment unwrap\nx = 2\n";
    let masked = mask_comments_only(Path::new("x.py"), src, false);
    assert_eq!(masked.len(), src.len());
    assert!(masked.contains("hello # world"));
    assert!(!masked.contains("real comment"));
}
