//! Topology cycle detection, fan-in, and Gini coupling tests.

use std::fs;
use stigmerig_scan::topology::{analyze_topology, TopologyOptions};

fn make_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("stigmerig_topo_{label}_{}_{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

#[test]
fn detects_ts_cycle_and_computes_fan_in() {
    let dir = make_temp_dir("cycle");
    let _ = fs::write(dir.join("a.ts"), "import { b } from './b';\nexport const a = b;\n");
    let _ = fs::write(dir.join("b.ts"), "import { a } from './a';\nexport const b = a;\n");
    let res = analyze_topology(&dir, &TopologyOptions {
        fail_on_cycles: true,
        ..TopologyOptions::default()
    });
    assert!(res.is_ok());
    if let Ok(r) = res {
        assert!(!r.ok);
        assert_eq!(r.total_nodes, 2);
        assert_eq!(r.total_edges, 2);
        assert_eq!(r.cycles.len(), 1);
        assert_eq!(r.max_fan_in, 1);
        assert!((r.component_independence - 0.0).abs() < f64::EPSILON);
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn passes_acyclic_rust_graph_with_fan_in_metric() {
    let dir = make_temp_dir("acyclic");
    let _ = fs::create_dir_all(dir.join("src"));
    let _ = fs::write(dir.join("src/lib.rs"), "pub mod a;\npub mod b;\n");
    let _ = fs::write(dir.join("src/a.rs"), "use crate::b;\n");
    let _ = fs::write(dir.join("src/b.rs"), "pub fn ok() {}\n");
    let res = analyze_topology(&dir, &TopologyOptions {
        fail_on_cycles: true,
        ..TopologyOptions::default()
    });
    assert!(res.is_ok());
    if let Ok(r) = res {
        assert!(r.ok);
        assert_eq!(r.cycles.len(), 0);
        assert_eq!(r.total_nodes, 3);
        assert_eq!(r.max_fan_in, 2);
        assert!((r.component_independence - 1.0).abs() < f64::EPSILON);
    }
    let _ = fs::remove_dir_all(&dir);
}
