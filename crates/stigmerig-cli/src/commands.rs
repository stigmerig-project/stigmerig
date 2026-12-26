//! Native command implementations for the `v0.19.0` CLI slice.

use crate::args::{TaskClaimArgs, TaskListArgs, TaskReviewArgs};
use crate::format::{encode_json, format_compact_task_list, maybe_emit_timing, write_stdout_line};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Instant;
use stigmerig_store::{
    claim_task, get_task, list_tasks, submit_for_review, verify_audit_chain, ListTasksFilter,
    SystemClock,
};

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
