//! Polyglot import graph and Tarjan SCC cycle analyzer.
//!
//! Mirrors `src/stigmerig/topology.py` and `src/stigmerig/health.py` JSON keys.

use crate::safe_walk::{read_regular_nonlink_bytes, walk_safe, SafeEntry, WalkOptions};
use crate::ScanError;
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

/// Maximum source file size read during topology extraction (`2 MiB`).
pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
const TOPO_EXTS: &[&str] = &["py", "ts", "tsx", "js", "jsx", "mjs", "cjs", "rs", "go"];
const TS_EXTS: &[&str] = &["ts", "tsx", "js", "jsx", "mjs", "cjs"];

/// Options for [`analyze_topology`].
#[derive(Debug, Clone, Default)]
pub struct TopologyOptions {
    pub include_lazy_imports: bool,
    pub fail_on_cycles: bool,
    pub max_fan_in: Option<usize>,
    pub exclude_dirs: Vec<String>,
    pub stop_root: Option<std::path::PathBuf>,
}

/// Report emitted by `health topology --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopologyReport {
    pub ok: bool,
    pub total_nodes: usize,
    pub total_edges: usize,
    pub cycles: Vec<Vec<String>>,
    pub deferred_cycles: Vec<Vec<String>>,
    pub max_fan_in: usize,
    pub component_independence: f64,
    pub component_balance_gini: f64,
}

fn is_topo_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .is_some_and(|e| TOPO_EXTS.iter().any(|t| *t == e))
}

fn normalize_posix(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." && parts.last().is_some_and(|p| *p != "..") {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    parts.join("/")
}

fn parent_posix(rel: &str) -> &str {
    rel.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn extract_ts_specs(text: &str) -> (Vec<String>, Vec<String>) {
    let mut hard = Vec::new();
    let mut deferred = Vec::new();
    if let Ok(re) = Regex::new(
        r#"(?:import|export)\s+(?:type\s+)?(?:[\w*{}\s,]+\s+from\s+)?['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\)"#,
    ) {
        for caps in re.captures_iter(text) {
            if let Some(m) = caps.get(1).or_else(|| caps.get(2)) {
                hard.push(m.as_str().to_string());
            }
        }
    }
    if let Ok(dre) = Regex::new(r#"\bimport\(\s*['"]([^'"]+)['"]\s*\)"#) {
        for caps in dre.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                deferred.push(m.as_str().to_string());
            }
        }
    }
    (hard, deferred)
}

fn extract_rust_specs(text: &str) -> Vec<String> {
    let mut specs = Vec::new();
    if let Ok(mod_re) = Regex::new(r"(?m)^\s*(?:pub\s+(?:\([^)]+\)\s+)?)?mod\s+([A-Za-z_]\w*)\s*;") {
        for caps in mod_re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                specs.push(format!("mod:{}", m.as_str()));
            }
        }
    }
    if let Ok(use_re) = Regex::new(r"(?m)^\s*(?:pub\s+(?:\([^)]+\)\s+)?)?use\s+([^;]+);") {
        for caps in use_re.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                specs.push(format!("use:{}", m.as_str().trim()));
            }
        }
    }
    specs
}

fn extract_py_specs(text: &str) -> (Vec<String>, Vec<String>) {
    let mut hard = Vec::new();
    let mut deferred = Vec::new();
    let imp_re = Regex::new(r"^(import|from)\s+([.\w]+)").ok();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indented = line.starts_with(' ') || line.starts_with('\t');
        if let Some(ref re) = imp_re {
            if let Some(caps) = re.captures(trimmed) {
                if let Some(m) = caps.get(2) {
                    if indented {
                        deferred.push(m.as_str().to_string());
                    } else {
                        hard.push(m.as_str().to_string());
                    }
                }
            }
        }
    }
    (hard, deferred)
}

fn extract_go_specs(text: &str) -> Vec<String> {
    let mut specs = Vec::new();
    if let Ok(single) = Regex::new(r#"(?m)^\s*import\s+(?:[A-Za-z_]\w*|\.|_)?\s*"([^"]+)""#) {
        for caps in single.captures_iter(text) {
            if let Some(m) = caps.get(1) {
                specs.push(m.as_str().to_string());
            }
        }
    }
    if let Ok(block) = Regex::new(r"(?s)\bimport\s*\(([^)]*)\)") {
        if let Ok(quoted) = Regex::new(r#""([^"]+)""#) {
            for bc in block.captures_iter(text) {
                if let Some(inner) = bc.get(1) {
                    for qc in quoted.captures_iter(inner.as_str()) {
                        if let Some(m) = qc.get(1) {
                            specs.push(m.as_str().to_string());
                        }
                    }
                }
            }
        }
    }
    specs
}

fn resolve_ts_spec(spec: &str, importer: &str, known: &BTreeSet<String>) -> Option<String> {
    if !spec.starts_with('.') {
        return None;
    }
    let dir = parent_posix(importer);
    let raw = if dir.is_empty() {
        spec.to_string()
    } else {
        format!("{dir}/{spec}")
    };
    let norm = normalize_posix(&raw);
    if known.contains(&norm) {
        return Some(norm);
    }
    for ext in TS_EXTS {
        let with_ext = format!("{norm}.{ext}");
        if known.contains(&with_ext) {
            return Some(with_ext);
        }
        let idx = format!("{norm}/index.{ext}");
        if known.contains(&idx) {
            return Some(idx);
        }
    }
    None
}

fn find_rust_crate_prefix(rel: &str, rs_files: &BTreeSet<String>) -> String {
    let mut cur = parent_posix(rel);
    while !cur.is_empty() {
        if rs_files.contains(&format!("{cur}/lib.rs")) || rs_files.contains(&format!("{cur}/main.rs")) {
            return cur.to_string();
        }
        cur = parent_posix(cur);
    }
    String::new()
}

fn match_rust_path(base: &str, segs: &[&str], rs_files: &BTreeSet<String>) -> Option<String> {
    for end in (1..=segs.len()).rev() {
        let sub = segs.get(..end)?.join("/");
        let joined = if base.is_empty() {
            sub
        } else {
            format!("{base}/{sub}")
        };
        let file_cand = format!("{joined}.rs");
        if rs_files.contains(&file_cand) {
            return Some(file_cand);
        }
        let mod_cand = format!("{joined}/mod.rs");
        if rs_files.contains(&mod_cand) {
            return Some(mod_cand);
        }
    }
    None
}

fn resolve_rust_spec(spec: &str, importer: &str, rs_files: &BTreeSet<String>) -> Option<String> {
    let crate_root = find_rust_crate_prefix(importer, rs_files);
    if let Some(mod_name) = spec.strip_prefix("mod:") {
        let file_name = importer.rsplit('/').next().unwrap_or(importer);
        let base = if matches!(file_name, "lib.rs" | "main.rs" | "mod.rs") {
            parent_posix(importer).to_string()
        } else {
            importer.strip_suffix(".rs").unwrap_or(importer).to_string()
        };
        return match_rust_path(&base, &[mod_name], rs_files);
    }
    let use_path = spec.strip_prefix("use:").unwrap_or(spec);
    let segs: Vec<&str> = use_path
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "*" && !s.starts_with('{'))
        .collect();
    let first = segs.first().copied()?;
    let tail = segs.get(1..)?;
    match first {
        "crate" => match_rust_path(&crate_root, tail, rs_files),
        "self" => match_rust_path(parent_posix(importer), tail, rs_files),
        "super" => match_rust_path(parent_posix(parent_posix(importer)), tail, rs_files),
        _ => None,
    }
}

fn resolve_py_spec(spec: &str, importer: &str, py_map: &BTreeMap<String, String>) -> Option<String> {
    let cleaned = spec.trim_start_matches('.');
    if cleaned.is_empty() {
        return None;
    }
    if let Some(target) = py_map.get(cleaned) {
        return (target != importer).then(|| target.clone());
    }
    let suffix = format!(".{cleaned}");
    let mut matches: Vec<&String> = py_map
        .iter()
        .filter(|(k, v)| k.ends_with(&suffix) && *v != importer)
        .map(|(_, v)| v)
        .collect();
    matches.sort_by_key(|p| (p.len(), p.as_str()));
    matches.first().map(|s| (*s).clone())
}

struct TarjanState<'a> {
    adj: &'a BTreeMap<String, BTreeSet<String>>,
    index: usize,
    indices: BTreeMap<String, usize>,
    lowlink: BTreeMap<String, usize>,
    stack: Vec<String>,
    on_stack: BTreeSet<String>,
    sccs: Vec<Vec<String>>,
}

impl TarjanState<'_> {
    fn strongconnect(&mut self, v: &str) {
        let idx = self.index;
        self.index += 1;
        self.indices.insert(v.to_string(), idx);
        self.lowlink.insert(v.to_string(), idx);
        self.stack.push(v.to_string());
        self.on_stack.insert(v.to_string());
        let neighbors: Vec<String> = self
            .adj
            .get(v)
            .map_or_else(Vec::new, |s| s.iter().cloned().collect());
        for w in neighbors {
            if !self.indices.contains_key(&w) {
                self.strongconnect(&w);
                let lw = self.lowlink.get(&w).copied().unwrap_or(idx);
                if let Some(lv) = self.lowlink.get_mut(v) {
                    *lv = (*lv).min(lw);
                }
            } else if self.on_stack.contains(&w) {
                let iw = self.indices.get(&w).copied().unwrap_or(idx);
                if let Some(lv) = self.lowlink.get_mut(v) {
                    *lv = (*lv).min(iw);
                }
            }
        }
        if self.lowlink.get(v) == self.indices.get(v) {
            let mut comp = Vec::new();
            while let Some(w) = self.stack.pop() {
                self.on_stack.remove(&w);
                let done = w == v;
                comp.push(w);
                if done {
                    break;
                }
            }
            comp.sort();
            self.sccs.push(comp);
        }
    }
}

fn bfs_shortest_cycle(
    start: &str,
    comp_set: &BTreeSet<String>,
    adj: &BTreeMap<String, BTreeSet<String>>,
) -> Option<Vec<String>> {
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    queue.push_back(vec![start.to_string()]);
    while let Some(path) = queue.pop_front() {
        let Some(curr) = path.last() else {
            continue;
        };
        let Some(nexts) = adj.get(curr) else {
            continue;
        };
        for nxt in nexts {
            if nxt == start && path.len() >= 2 {
                return Some(path);
            }
            if comp_set.contains(nxt) && visited.insert(nxt.clone()) {
                let mut next_path = path.clone();
                next_path.push(nxt.clone());
                queue.push_back(next_path);
            }
        }
    }
    None
}

fn find_cycles(
    nodes: &[String],
    adj: &BTreeMap<String, BTreeSet<String>>,
) -> (Vec<Vec<String>>, BTreeSet<String>) {
    let mut state = TarjanState {
        adj,
        index: 0,
        indices: BTreeMap::new(),
        lowlink: BTreeMap::new(),
        stack: Vec::new(),
        on_stack: BTreeSet::new(),
        sccs: Vec::new(),
    };
    for node in nodes {
        if !state.indices.contains_key(node) {
            state.strongconnect(node);
        }
    }
    let mut cycles = Vec::new();
    let mut cyclic_nodes = BTreeSet::new();
    let mut seen_keys = BTreeSet::new();
    for comp in state.sccs {
        if comp.len() < 2 {
            continue;
        }
        let comp_set: BTreeSet<String> = comp.iter().cloned().collect();
        cyclic_nodes.extend(comp.iter().cloned());
        for start in &comp {
            if cycles.len() >= 100 {
                break;
            }
            if let Some(found) = bfs_shortest_cycle(start, &comp_set, adj) {
                if let Some((min_idx, _)) = found.iter().enumerate().min_by(|a, b| a.1.cmp(b.1)) {
                    let mut canon = Vec::with_capacity(found.len());
                    if let Some(tail) = found.get(min_idx..) {
                        canon.extend_from_slice(tail);
                    }
                    if let Some(head) = found.get(..min_idx) {
                        canon.extend_from_slice(head);
                    }
                    if seen_keys.insert(canon.clone()) {
                        cycles.push(canon);
                    }
                }
            }
        }
    }
    (cycles, cyclic_nodes)
}

#[allow(clippy::cast_precision_loss)]
fn compute_gini(nodes: &[String]) -> f64 {
    if nodes.len() <= 1 {
        return 0.0;
    }
    let mut buckets: BTreeMap<&str, usize> = BTreeMap::new();
    for node in nodes {
        let comp = node.split_once('/').map_or("(root)", |(top, _)| top);
        *buckets.entry(comp).or_insert(0) += 1;
    }
    let mut vals: Vec<usize> = buckets.into_values().collect();
    vals.sort_unstable();
    let k = vals.len();
    let total: usize = vals.iter().sum();
    if k <= 1 || total == 0 {
        return 0.0;
    }
    let mut weighted = 0_f64;
    for (i, val) in vals.into_iter().enumerate() {
        let coeff = (2.0 * ((i + 1) as f64)) - (k as f64) - 1.0;
        weighted += coeff * (val as f64);
    }
    let raw = weighted / ((k as f64) * (total as f64));
    (raw * 10_000.0).round() / 10_000.0
}

fn read_extracted(entry: &SafeEntry) -> (String, String, Vec<String>, Vec<String>) {
    let ext = entry
        .path
        .extension()
        .and_then(|e| e.to_str())
        .map_or_else(String::new, str::to_ascii_lowercase);
    let Ok(raw) = read_regular_nonlink_bytes(&entry.path, MAX_FILE_BYTES) else {
        return (entry.rel_posix.clone(), ext, Vec::new(), Vec::new());
    };
    let text = String::from_utf8_lossy(&raw);
    let (hard, deferred) = match ext.as_str() {
        "py" => extract_py_specs(&text),
        "rs" => (extract_rust_specs(&text), Vec::new()),
        "go" => (extract_go_specs(&text), Vec::new()),
        _ => extract_ts_specs(&text),
    };
    (entry.rel_posix.clone(), ext, hard, deferred)
}

struct GraphIndices {
    py_map: BTreeMap<String, String>,
    ts_set: BTreeSet<String>,
    rs_set: BTreeSet<String>,
    nodes: Vec<String>,
}

fn build_graph_indices(extracted: &[(String, String, Vec<String>, Vec<String>)]) -> GraphIndices {
    let mut py_map = BTreeMap::new();
    let mut ts_set = BTreeSet::new();
    let mut rs_set = BTreeSet::new();
    let mut nodes_set = BTreeSet::new();
    for (rel, ext, _, _) in extracted {
        nodes_set.insert(rel.clone());
        match ext.as_str() {
            "py" => {
                let dotted = rel
                    .strip_suffix("/__init__.py")
                    .or_else(|| rel.strip_suffix(".py"))
                    .unwrap_or(rel)
                    .replace('/', ".");
                py_map.insert(dotted, rel.clone());
            }
            "rs" => {
                rs_set.insert(rel.clone());
            }
            "go" => {}
            _ => {
                ts_set.insert(rel.clone());
            }
        }
    }
    GraphIndices {
        py_map,
        ts_set,
        rs_set,
        nodes: nodes_set.into_iter().collect(),
    }
}

fn build_adjacency_maps(
    extracted: &[(String, String, Vec<String>, Vec<String>)],
    idx: &GraphIndices,
    include_lazy: bool,
) -> (BTreeMap<String, BTreeSet<String>>, BTreeMap<String, BTreeSet<String>>) {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut full_adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in &idx.nodes {
        adj.entry(node.clone()).or_default();
        full_adj.entry(node.clone()).or_default();
    }
    for (rel, ext, hard, deferred) in extracted {
        let resolve = |spec: &str| match ext.as_str() {
            "py" => resolve_py_spec(spec, rel, &idx.py_map),
            "rs" => resolve_rust_spec(spec, rel, &idx.rs_set),
            "go" => None,
            _ => resolve_ts_spec(spec, rel, &idx.ts_set),
        };
        for spec in hard {
            if let Some(tgt) = resolve(spec).filter(|t| t != rel) {
                adj.entry(rel.clone()).or_default().insert(tgt.clone());
                full_adj.entry(rel.clone()).or_default().insert(tgt);
            }
        }
        for spec in deferred {
            if let Some(tgt) = resolve(spec).filter(|t| t != rel) {
                full_adj.entry(rel.clone()).or_default().insert(tgt.clone());
                if include_lazy {
                    adj.entry(rel.clone()).or_default().insert(tgt);
                }
            }
        }
    }
    (adj, full_adj)
}

/// Build polyglot import graph under `root` and compute SCC cycles and coupling metrics.
///
/// # Errors
/// Returns [`ScanError`] on unsafe root paths or unreadable source files.
#[allow(clippy::cast_precision_loss)]
pub fn analyze_topology(root: &Path, opts: &TopologyOptions) -> Result<TopologyReport, ScanError> {
    let entries: Vec<SafeEntry> = walk_safe(
        root,
        &WalkOptions {
            exclude_dirs: opts.exclude_dirs.clone(),
            stop_root: opts.stop_root.clone(),
            ..WalkOptions::default()
        },
    )?
    .into_iter()
    .filter(|e| is_topo_path(&e.path))
    .collect();
    let extracted: Vec<_> = entries.par_iter().map(read_extracted).collect();
    let indices = build_graph_indices(&extracted);
    let (adj, full_adj) = build_adjacency_maps(&extracted, &indices, opts.include_lazy_imports);
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_edges = 0_usize;
    for targets in adj.values() {
        total_edges += targets.len();
        for tgt in targets {
            *in_degree.entry(tgt.clone()).or_insert(0) += 1;
        }
    }
    let max_fan_in = in_degree.into_values().max().unwrap_or(0);
    let (cycles, cyclic_nodes) = find_cycles(&indices.nodes, &adj);
    let (all_cycles, _) = find_cycles(&indices.nodes, &full_adj);
    let hard_keys: BTreeSet<Vec<String>> = cycles.iter().cloned().collect();
    let deferred_cycles: Vec<Vec<String>> = all_cycles
        .into_iter()
        .filter(|c| !hard_keys.contains(c))
        .collect();
    let total = indices.nodes.len();
    let component_independence = if total == 0 {
        1.0
    } else {
        let ratio = ((total.saturating_sub(cyclic_nodes.len())) as f64) / (total as f64);
        (ratio * 10_000.0).round() / 10_000.0
    };
    let component_balance_gini = compute_gini(&indices.nodes);
    let ok = (!opts.fail_on_cycles || cycles.is_empty())
        && opts.max_fan_in.is_none_or(|cap| max_fan_in <= cap);
    Ok(TopologyReport {
        ok,
        total_nodes: total,
        total_edges,
        cycles,
        deferred_cycles,
        max_fan_in,
        component_independence,
        component_balance_gini,
    })
}
