//! Native command implementations for the `v0.19.0` CLI slice.

use crate::args::{
    GateChangedArgs, HealthScanArgs, HealthTopologyArgs, SecretsScanArgs, TaskClaimArgs,
    TaskListArgs, TaskReviewArgs, TrapsScanArgs,
};
use crate::format::{encode_json, format_compact_task_list, maybe_emit_timing, write_stdout_line};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Instant;
use stigmerig_scan::gate::{run_gate_changed, GateOptions, TaskGateContext};
use stigmerig_scan::health::{scan_health, HealthScanOptions};
use stigmerig_scan::leaks::{scan_leaks, LeaksScanOptions};
use stigmerig_scan::topology::{analyze_topology, TopologyOptions};
use stigmerig_scan::traps::{load_promoted_traps_file, scan_traps, TrapScanOptions};
use stigmerig_scan::ScanError;
use stigmerig_store::{
    claim_task, get_task, list_tasks, submit_for_review, verify_audit_chain, ListTasksFilter,
    SystemClock,
};

/// Typed CLI failure distinguishing exit code `2` JSON fallbacks from exit code `1` errors.
pub struct CliFailure {
    pub code: u8,
    pub stderr_msg: Option<String>,
}

impl From<String> for CliFailure {
    fn from(msg: String) -> Self {
        Self {
            code: 1,
            stderr_msg: Some(msg),
        }
    }
}

const HELP_TEXT: &str = "\
usage: stigmerig [-h] [--rig-dir RIG_DIR]
                 {guide,refocus,task,audit} ...

Sovereign local-first multi-agent stigmergy coordination engine (native Rust slice)

positional arguments:
  {guide,refocus,task,audit}
    guide               Emit L1 overview or policy JSON
    refocus             Compact post-compaction queue anchor
    task                list, get, claim, or review tasks
    audit               verify WORM audit chain

options:
  -h, --help            show this help message and exit
  --rig-dir RIG_DIR     Path to .stigmerig state directory (defaults to $STIGMERIG_ROOT or .stigmerig)";

/// Print top-level CLI help text.
///
/// # Errors
/// Returns an error string on stdout failure.
pub fn run_help() -> Result<(), String> {
    write_stdout_line(HELP_TEXT).map_err(|e| format!("stdout failed: {e}"))
}

fn load_rig_json(rig_dir: &Path) -> Value {
    std::fs::read_to_string(rig_dir.join("rig.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_else(|| json!({}))
}

/// Emit `guide [--json]` matching Python `guide.py` L1 JSON keys.
///
/// # Errors
/// Returns an error string on encoding or stdout failure.
pub fn run_guide(rig_dir: &Path, as_json: bool) -> Result<(), String> {
    if !as_json {
        return write_stdout_line("StigmeRig L1 Guide: task list|get|claim|review | audit verify | refocus | guide --json")
            .map_err(|e| e.to_string());
    }
    let cfg = load_rig_json(rig_dir);
    let abs_rig = std::fs::canonicalize(rig_dir).unwrap_or_else(|_| rig_dir.to_path_buf());
    let rig_str = abs_rig.to_string_lossy().replace("\\\\?\\", "");
    let payload = build_guide_payload(&cfg, &rig_str);
    let text = encode_json(&payload, false).map_err(|e| e.to_string())?;
    write_stdout_line(&text).map_err(|e| e.to_string())
}

fn build_guide_payload(cfg: &Value, rig_str: &str) -> Value {
    let policy_tier = cfg.get("policy_tier").and_then(Value::as_str).unwrap_or("solo");
    let plans_dir = cfg.get("plans_dir").and_then(Value::as_str).unwrap_or("docs/plans");
    let retros_dir = cfg.get("retros_dir").and_then(Value::as_str).unwrap_or(".stigmerig/retros");
    let max_pending = cfg.get("max_pending_review").cloned().unwrap_or_else(|| json!(3));
    let enforce_lock = cfg.get("enforce_test_lock").and_then(Value::as_bool).unwrap_or(false);
    let enforce_health = cfg.get("enforce_code_health").and_then(Value::as_bool).unwrap_or(true);
    let max_diff = cfg.get("max_diff_lines").cloned().unwrap_or_else(|| json!(400));
    let tags = cfg.get("high_friction_tags").cloned().unwrap_or_else(|| {
        json!(["destructive", "infra", "migration", "release", "security"])
    });
    let globs = cfg.get("high_friction_globs").cloned().unwrap_or_else(|| json!([]));
    json!({
        "ok": true,
        "tier": "L1",
        "golden_path": [
            "stigmerig task claim --next --agent <name> \u{2014} Claim top unblocked task",
            "stigmerig gate --changed --json \u{2014} Verify secrets, traps, health, test-lock",
            "stigmerig task review --id <ID> / done \u{2014} Verify & close with --evidence",
            "stigmerig refocus \u{2014} Compact post-compaction queue anchor"
        ],
        "topics": guide_topics(),
        "policy": {
            "rig_dir": rig_str.trim_start_matches("//?/"),
            "policy_tier": policy_tier,
            "plans_dir": plans_dir,
            "retros_dir": retros_dir,
            "plan_review": cfg.get("plan_review").cloned().unwrap_or_else(|| json!({ "independence_mode": "zero_episode" })),
            "max_pending_review": max_pending,
            "max_active_plans": cfg.get("max_active_plans").cloned().unwrap_or(Value::Null),
            "enforce_test_lock": enforce_lock,
            "enforce_code_health": enforce_health,
            "max_diff_lines": max_diff,
            "high_friction_tags": tags,
            "high_friction_globs": globs,
            "capabilities": { "core": 36, "compact": 4, "companion": 5 },
            "traps_registry": Value::Null
        }
    })
}

fn guide_topics() -> Value {
    json!([
        { "name": "init", "summary": "Initialize state, AGENTS.md markers, and rig.json." },
        { "name": "doctor", "summary": "Run 4-chunk health triage (read-only unless --fix without --dry-run)." },
        { "name": "guide", "summary": "Emit L1 overview or topic L2/L3 reference." },
        { "name": "task", "summary": "Create, list, claim, review, approve, or close tasks." },
        { "name": "audit", "summary": "Append, verify, summarize, witness, and report WORM audit chains." }
    ])
}

/// Emit `refocus [--no-git] [--json]` matching Python `cli.py` output.
///
/// # Errors
/// Returns an error string on store or stdout failure.
pub fn run_refocus(rig_dir: &Path, as_json: bool) -> Result<(), String> {
    let filter = ListTasksFilter { active_only: true, ..ListTasksFilter::default() };
    let tasks = list_tasks(rig_dir, &filter).map_err(|e| e.to_string())?;
    let mut working = 0_usize;
    let mut review = 0_usize;
    let mut blocked = 0_usize;
    let mut todo = 0_usize;
    for t in &tasks {
        match t.status.as_str() {
            "working" => working += 1,
            "review" => review += 1,
            "blocked" => blocked += 1,
            "todo" => todo += 1,
            _ => {}
        }
    }
    let next_action = tasks
        .first()
        .map_or_else(|| "Queue clear".to_string(), |t| format!("Claim next task {}", t.id));
    if as_json {
        let abs_rig = std::fs::canonicalize(rig_dir).unwrap_or_else(|_| rig_dir.to_path_buf());
        let active: Vec<Value> = tasks
            .iter()
            .map(|t| json!({ "id": t.id, "status": t.status, "title": t.title, "parent_id": t.parent_id }))
            .collect();
        let payload = json!({
            "rig_dir": abs_rig.to_string_lossy().trim_start_matches("\\\\?\\"),
            "counts": { "working": working, "review": review, "blocked": blocked, "todo": todo, "total_active": tasks.len() },
            "active_tasks": active,
            "modified_files": [],
            "next_action": next_action,
            "resource_meter": { "total_tokens": 0, "cache_hit_ratio": Value::Null, "cost_usd": 0.0, "duration_ms": 0, "budget_status": "unconfigured" }
        });
        let text = encode_json(&payload, false).map_err(|e| e.to_string())?;
        return write_stdout_line(&text).map_err(|e| e.to_string());
    }
    let rig_name = rig_dir.file_name().and_then(|n| n.to_str()).unwrap_or(".stigmerig");
    let mut lines = vec![format!(
        "REFOCUS | rig={rig_name} | working={working} review={review} blocked={blocked} todo={todo}"
    )];
    for t in &tasks {
        lines.push(format!("  [{}] {}: {}", t.status, t.id, t.title));
    }
    lines.push("Modified (0): clean".to_string());
    lines.push(format!("Next: {next_action}"));
    lines.push("Meter: 0 tok | cache n/a | $0.00 | 0ms | budget=unconfigured".to_string());
    write_stdout_line(&lines.join("\n")).map_err(|e| e.to_string())
}

/// Emit `task list` with optional phase timing stderr JSON when `STIGMERIG_TIMING=1`.
///
/// # Errors
/// Returns an error string on store, JSON, or stdout failure.
pub fn run_task_list(
    rig_dir: &Path,
    opts: &TaskListArgs,
    timing: bool,
    t0: Instant,
    startup_parse_ms: f64,
) -> Result<(), String> {
    let t_sql = Instant::now();
    let active_only = !opts.all && opts.status.is_none();
    let filter = ListTasksFilter {
        status: opts.status.as_deref(),
        parent_id: opts.parent.as_deref(),
        team: opts.team.as_deref(),
        active_only,
    };
    let tasks = list_tasks(rig_dir, &filter).map_err(|e| e.to_string())?;
    let sqlite_ms = t_sql.elapsed().as_secs_f64() * 1000.0;

    let t_json = Instant::now();
    let text = if opts.json {
        encode_json(&tasks, opts.compact).map_err(|e| e.to_string())?
    } else {
        format_compact_task_list(&tasks)
    };
    write_stdout_line(&text).map_err(|e| e.to_string())?;
    let json_ms = t_json.elapsed().as_secs_f64() * 1000.0;
    let total_ms = t0.elapsed().as_secs_f64() * 1000.0;
    maybe_emit_timing(timing, startup_parse_ms, sqlite_ms, json_ms, total_ms);
    Ok(())
}

/// Emit `task get --id <ID>`.
///
/// # Errors
/// Returns an error string if the task is missing or store fails.
pub fn run_task_get(rig_dir: &Path, task_id: &str) -> Result<(), String> {
    let task = get_task(rig_dir, task_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("task not found: {task_id}"))?;
    let text = encode_json(&task, false).map_err(|e| e.to_string())?;
    write_stdout_line(&text).map_err(|e| e.to_string())
}

/// Execute `task claim`.
///
/// # Errors
/// Returns an error string on conflict, validation, or store error.
pub fn run_task_claim(rig_dir: &Path, opts: &TaskClaimArgs) -> Result<(), String> {
    let clk = SystemClock;
    claim_task(rig_dir, &opts.id, &opts.agent, opts.ttl, opts.force_backpressure, &clk)
        .map_err(|e| e.to_string())?;
    if opts.json {
        let payload = json!({ "ok": true, "task_id": opts.id, "claimed_by": opts.agent });
        let text = encode_json(&payload, false).map_err(|e| e.to_string())?;
        write_stdout_line(&text).map_err(|e| e.to_string())
    } else {
        write_stdout_line(&format!("Task {} claimed by {}", opts.id, opts.agent))
            .map_err(|e| e.to_string())
    }
}

/// Execute `task review` matching Python JSON output.
///
/// # Errors
/// Returns an error string on conflict, validation, or store error.
pub fn run_task_review(rig_dir: &Path, opts: &TaskReviewArgs) -> Result<(), String> {
    let clk = SystemClock;
    submit_for_review(rig_dir, &opts.id, &opts.agent, &opts.summary, &clk)
        .map_err(|e| e.to_string())?;
    let review_count = list_tasks(
        rig_dir,
        &ListTasksFilter { status: Some("review"), ..ListTasksFilter::default() },
    )
    .map_or(1, |v| v.len());
    let payload = json!({
        "ok": true,
        "task_id": opts.id,
        "message": "Task submitted for review",
        "readiness": {
            "has_diff_metrics": false,
            "has_touched_files": false,
            "has_verification_cmd": false,
            "has_evidence": false
        },
        "review_card": {
            "task_id": opts.id,
            "summary": opts.summary,
            "gates": { "verification": false, "evidence": false },
            "net_loc": Value::Null,
            "risk_tags": [],
            "review_queue": format!("{review_count}/3")
        }
    });
    let text = encode_json(&payload, false).map_err(|e| e.to_string())?;
    write_stdout_line(&text).map_err(|e| e.to_string())
}

/// Execute `audit verify [--json]`.
///
/// # Errors
/// Returns an error string if the audit chain is invalid or cannot be read.
pub fn run_audit_verify(rig_dir: &Path, as_json: bool) -> Result<(), String> {
    let res = verify_audit_chain(rig_dir).map_err(|e| e.to_string())?;
    if as_json {
        let text = encode_json(&res, false).map_err(|e| e.to_string())?;
        write_stdout_line(&text).map_err(|e| e.to_string())?;
    } else {
        let label = if res.ok { "PASSED" } else { "FAILED" };
        write_stdout_line(&format!("Audit verification {label}: {}", res.message))
            .map_err(|e| e.to_string())?;
    }
    if res.ok {
        Ok(())
    } else {
        Err(res.message)
    }
}

fn ws_root_from_rig(rig_dir: &Path) -> PathBuf {
    let resolved = std::fs::canonicalize(rig_dir).unwrap_or_else(|_| rig_dir.to_path_buf());
    resolved
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

fn emit_scan_error(err: ScanError) -> CliFailure {
    let payload = match err {
        ScanError::NonlinearPattern { nonlinear_trap_ids } => Some(json!({
            "ok": false,
            "code": "TRAP_NONLINEAR_PATTERN",
            "nonlinear_trap_ids": nonlinear_trap_ids,
            "remediation": "Set STIGMERIG_ENGINE=python for legacy traps",
        })),
        ScanError::PyAstParityUnverified => Some(json!({
            "ok": false,
            "code": "PY_AST_PARITY_UNVERIFIED",
            "remediation": "Set STIGMERIG_ENGINE=python for Python AST health parity",
        })),
        other => {
            return CliFailure {
                code: 1,
                stderr_msg: Some(other.to_string()),
            };
        }
    };
    if let Some(val) = payload {
        let _ = write_stdout_line(&encode_json(&val, false).unwrap_or_else(|_| val.to_string()));
    }
    CliFailure {
        code: 2,
        stderr_msg: None,
    }
}

fn build_task_gate_context(rig_dir: &Path, task_id: Option<&str>) -> TaskGateContext {
    let cfg = load_rig_json(rig_dir);
    let enforce_test_lock = cfg
        .get("enforce_test_lock")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let high_friction_tags = cfg
        .get("high_friction_tags")
        .and_then(Value::as_array)
        .map_or_else(
            || {
                ["destructive", "infra", "migration", "release", "security"]
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect()
            },
            |arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            },
        );
    let high_friction_globs = cfg
        .get("high_friction_globs")
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        });
    let mut ctx = TaskGateContext {
        task_id: task_id.map(str::to_string),
        tags: Vec::new(),
        archetype: None,
        locked_tests: Vec::new(),
        high_friction_tags,
        high_friction_globs,
        enforce_test_lock,
    };
    if let Some(id) = task_id {
        if let Ok(Some(task)) = get_task(rig_dir, id) {
            ctx.tags = task
                .tags
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            ctx.archetype = task.archetype;
        }
    }
    ctx
}

fn emit_json_ok(val: &impl serde::Serialize, ok: bool) -> Result<(), CliFailure> {
    let text = encode_json(val, false).map_err(|e| CliFailure::from(e.to_string()))?;
    write_stdout_line(&text).map_err(|e| CliFailure::from(e.to_string()))?;
    if ok {
        Ok(())
    } else {
        Err(CliFailure {
            code: 1,
            stderr_msg: None,
        })
    }
}

/// Execute `traps scan`.
///
/// # Errors
/// Returns [`CliFailure`] with code `2` on non-linear traps or `1` on violations/errors.
pub fn run_traps_scan(rig_dir: &Path, args: &TrapsScanArgs) -> Result<(), CliFailure> {
    let root = args.root.clone().unwrap_or_else(|| ws_root_from_rig(rig_dir));
    let traps_path = rig_dir.join("traps.json");
    let traps = load_promoted_traps_file(&traps_path).map_err(emit_scan_error)?;
    let reg_str = traps_path.to_string_lossy().replace("\\\\?\\", "");
    let opts = TrapScanOptions {
        registry: reg_str.clone(),
        registries: vec![reg_str],
        strict_dfa: args.strict_dfa,
        exclude_dirs: Vec::new(),
        stop_root: Some(ws_root_from_rig(rig_dir)),
    };
    let t_scan = Instant::now();
    let report = scan_traps(&root, &traps, &opts).map_err(emit_scan_error)?;
    let scan_ms = t_scan.elapsed().as_secs_f64() * 1000.0;
    if std::env::var("STIGMERIG_TIMING").as_deref() == Ok("1") {
        let rounded = (scan_ms * 1000.0).round() / 1000.0;
        crate::format::write_stderr_line(&format!("{{\"traps_scan_internal_ms\":{rounded}}}"));
    }
    emit_json_ok(&report, report.ok)
}

/// Execute `secrets scan`.
///
/// # Errors
/// Returns [`CliFailure`] with code `1` on findings, file-cap overflow, or I/O failure.
pub fn run_secrets_scan(rig_dir: &Path, args: &SecretsScanArgs) -> Result<(), CliFailure> {
    let root = args.root.clone().unwrap_or_else(|| ws_root_from_rig(rig_dir));
    let opts = LeaksScanOptions {
        paths: (!args.paths.is_empty()).then(|| args.paths.clone()),
        entropy: args.entropy,
        max_files: args.max_files,
        allow_large_root: args.allow_large_root,
        extra_patterns: Vec::new(),
        exclude_dirs: Vec::new(),
        stop_root: Some(ws_root_from_rig(rig_dir)),
    };
    let report = scan_leaks(&root, &opts).map_err(emit_scan_error)?;
    emit_json_ok(&report, report.ok)
}

/// Execute `health scan`.
///
/// # Errors
/// Returns [`CliFailure`] with code `2` on `.py` files or `1` on violations/errors.
pub fn run_health_scan(rig_dir: &Path, args: &HealthScanArgs) -> Result<(), CliFailure> {
    let root = args.root.clone().unwrap_or_else(|| ws_root_from_rig(rig_dir));
    let opts = HealthScanOptions {
        max_loc: args.max_loc.unwrap_or(60),
        max_cc: args.max_cc.unwrap_or(15),
        max_params: args.max_params.unwrap_or(6),
        min_clone_stmts: args.min_clone_stmts.unwrap_or(12),
        allow_py_shadow: false,
        exclude_dirs: Vec::new(),
        stop_root: Some(ws_root_from_rig(rig_dir)),
    };
    let report = scan_health(&root, &opts).map_err(emit_scan_error)?;
    emit_json_ok(&report, report.ok)
}

/// Execute `health topology`.
///
/// # Errors
/// Returns [`CliFailure`] with code `1` on cycle/fan-in violations or I/O errors.
pub fn run_health_topology(rig_dir: &Path, args: &HealthTopologyArgs) -> Result<(), CliFailure> {
    let root = args.root.clone().unwrap_or_else(|| ws_root_from_rig(rig_dir));
    let opts = TopologyOptions {
        include_lazy_imports: args.include_lazy_imports,
        fail_on_cycles: args.fail_on_cycles,
        max_fan_in: args.max_fan_in,
        exclude_dirs: Vec::new(),
        stop_root: Some(ws_root_from_rig(rig_dir)),
    };
    let report = analyze_topology(&root, &opts).map_err(emit_scan_error)?;
    emit_json_ok(&report, report.ok)
}

/// Execute `gate --changed`.
///
/// # Errors
/// Returns [`CliFailure`] with code `2` on fallback conditions or `1` on gate failures.
pub fn run_gate(rig_dir: &Path, args: &GateChangedArgs) -> Result<(), CliFailure> {
    let root = ws_root_from_rig(rig_dir);
    let ctx = build_task_gate_context(rig_dir, args.task_id.as_deref());
    let opts = GateOptions {
        no_cache: args.no_cache,
        release_check: false,
        entropy: args.entropy,
        max_loc: 60,
        max_cc: 15,
        max_params: 6,
        min_clone_stmts: 12,
        strict_dfa: args.strict_dfa,
    };
    let report = run_gate_changed(&root, rig_dir, Some(&ctx), &opts).map_err(emit_scan_error)?;
    emit_json_ok(&report, report.ok)
}
