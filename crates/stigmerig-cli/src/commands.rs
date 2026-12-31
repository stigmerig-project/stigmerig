//! Native command implementations for the `v0.19.0` CLI slice.

use crate::args::{
    GateChangedArgs, HealthScanArgs, HealthTopologyArgs, SecretsScanArgs, TaskClaimArgs,
    TaskListArgs, TaskReviewArgs, TrapsScanArgs,
};
use crate::format::{encode_json, format_compact_task_list, maybe_emit_timing, write_stdout_line};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Instant;
use stigmerig_domain::{redact_sentinel_or_marker_path, redact_sentinel_path, TaskRecord};
use stigmerig_scan::gate::{run_gate_changed, GateOptions, TaskGateContext};
use stigmerig_scan::health::{scan_health, HealthScanOptions};
use stigmerig_scan::leaks::{scan_leaks, LeaksScanOptions};
use stigmerig_scan::topology::{analyze_topology, TopologyOptions};
use stigmerig_scan::traps::{load_promoted_traps_file, scan_traps, TrapScanOptions};
use stigmerig_scan::ScanError;
use stigmerig_store::queries::{claim_task_with_paths, ClaimWithPathsRequest};
use stigmerig_store::{
    get_task, list_tasks, open_readonly, submit_for_review, verify_audit_chain, ListTasksFilter,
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
                 {init,task,audit,nist,board,telemetry,worktree,traps,health,secrets,checkpoint,plan,guide,install,ui,refocus,doctor,mcp,gate,policy,version,escalation,pushback,press} ...

Sovereign local-first multi-agent stigmergy coordination engine

positional arguments:
  {init,task,audit,nist,board,telemetry,worktree,traps,health,secrets,checkpoint,plan,guide,install,ui,refocus,doctor,mcp,gate,policy,version,escalation,pushback,press}
    init                Initialize coordination state directory
    task                Manage task lifecycle
    audit               Manage WORM hash-chain audit log
    nist                Alias for NIST AI compliance report commands
    board               Sync Task_Board.md
    telemetry           Export telemetry and sequence diagrams
    worktree            Manage isolated git worktrees
    traps               Scan, seed, verify, and manage polyglot trap invariants
    health              Polyglot unit health, clone, and topology checks
    secrets             Scan files and staged diffs for credential leaks
    checkpoint          Create or safely restore pre-wave checkpoints
    plan                Parse markdown plans, check WIP caps, and advance rolling waves
    guide               Show on-demand CLI capabilities and rig.json policy
    install             Scan clients and install or check bundled StigmeRig skills
    ui                  Serve or manage the local StigmeRig Kanban UI
    refocus             Print a compact post-compaction intent anchor
    doctor              Run read-only 4-chunk Cowan health triage
    mcp                 Run native stdio MCP server
    gate                Run unified secrets, traps, health, test-lock, and Red-First receipt gate
    policy              Validate, preview, explain, simulate, or safely apply rig.json policy profiles
    version             Check, compute, and deterministically bump versions
    escalation          Inspect, resolve, promote, simulate, and export escalation precedents
    pushback            Run deterministic preflight pushback tripwires
    press               Render Post, Journal, and Front Page progress digests

options:
  -h, --help            show this help message and exit
  --rig-dir RIG_DIR     Path to .stigmerig state directory (defaults to $STIGMERIG_ROOT or .stigmerig)

Command Tiers:
  Daily Loop:         task, plan, board, refocus, guide
  Quality & Security: gate, traps, secrets, health, pushback
  Oversight & Release: audit, nist, telemetry, press, version
  Governance & Admin: init, doctor, policy, escalation, checkpoint, worktree, install, mcp, ui";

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
        return write_stdout_line("StigmeRig L1 Guide: init | task create|list|get|claim|review|approve|done | audit verify | refocus | guide --json")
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

fn format_refocus_next_action(tasks: &[&TaskRecord]) -> String {
    if let Some(t) = tasks.iter().find(|t| t.status == "review") {
        return format!("Verify and approve {}", t.id);
    }
    if let Some(t) = tasks.iter().find(|t| t.status == "working") {
        return format!("Run targeted checks and submit {} via 'stigmerig task review'", t.id);
    }
    if let Some(t) = tasks.iter().find(|t| t.status == "blocked") {
        return format!("Resolve blocker on {}", t.id);
    }
    if let Some(t) = tasks.iter().find(|t| t.status == "todo") {
        return format!("Claim next task {}", t.id);
    }
    "Queue idle; inspect uncommitted diff or create a scoped task".to_string()
}

fn bucket_refocus_tasks(tasks: &[TaskRecord]) -> Vec<&TaskRecord> {
    let mut working = Vec::new();
    let mut review = Vec::new();
    let mut blocked = Vec::new();
    let mut todo = Vec::new();
    for t in tasks {
        match t.status.as_str() {
            "working" => working.push(t),
            "review" => review.push(t),
            "blocked" => blocked.push(t),
            _ => todo.push(t),
        }
    }
    working.extend(review);
    working.extend(blocked);
    working.extend(todo);
    working
}

fn redact_sentinel_text(text: &str) -> String {
    text.split_whitespace()
        .map(|tok| {
            let trimmed = tok.trim_matches(|c: char| ",;:()[]{}\"'".contains(c));
            if trimmed.is_empty() {
                return tok.to_string();
            }
            let redacted = redact_sentinel_path(trimmed);
            if redacted == "[REDACTED_SENTINEL_PATH]" {
                tok.replace(trimmed, &redacted)
            } else {
                tok.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_private_scope_task(team: &str, tags: Option<&str>) -> bool {
    if team.trim().eq_ignore_ascii_case("personal") {
        return true;
    }
    let Some(raw) = tags.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    if raw.starts_with('[') {
        if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(raw) {
            return items
                .iter()
                .filter_map(Value::as_str)
                .any(|t| t.trim().eq_ignore_ascii_case("personal"));
        }
    }
    raw.split(',')
        .any(|t| t.trim().eq_ignore_ascii_case("personal"))
}

fn load_claimed_paths(rig_dir: &Path, task_id: &str) -> Vec<String> {
    let Ok(conn) = open_readonly(rig_dir, &rig_dir.join("queue.db")) else {
        return Vec::new();
    };
    let raw: Option<String> = conn
        .query_row(
            "SELECT claimed_paths_json FROM tasks WHERE id = ?1",
            [task_id],
            |row| row.get(0),
        )
        .ok();
    let Some(json_str) = raw else {
        return Vec::new();
    };
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&json_str) else {
        return Vec::new();
    };
    items
        .into_iter()
        .filter_map(|v| v.as_str().map(redact_sentinel_or_marker_path))
        .collect()
}

fn load_last_audit_hash(rig_dir: &Path, task_id: &str) -> Option<String> {
    let audit_db = rig_dir.join("audit.db");
    if !audit_db.is_file() {
        return None;
    }
    let conn = open_readonly(rig_dir, &audit_db).ok()?;
    let by_task: Option<String> = conn
        .query_row(
            "SELECT entry_hash FROM audit_log WHERE task_id = ?1 ORDER BY id DESC LIMIT 1",
            [task_id],
            |row| row.get(0),
        )
        .ok();
    if by_task.is_some() {
        return by_task;
    }
    conn.query_row(
        "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1",
        [],
        |row| row.get(0),
    )
    .ok()
}

fn load_active_trap_summaries(rig_dir: &Path) -> Vec<Value> {
    let traps = load_promoted_traps_file(&rig_dir.join("traps.json")).unwrap_or_default();
    traps
        .into_iter()
        .take(5)
        .map(|t| {
            json!({
                "id": t.trap_id,
                "title": redact_sentinel_text(&t.title),
            })
        })
        .collect()
}

fn read_git_head_commit(rig_dir: &Path, no_git: bool) -> Option<String> {
    if no_git {
        return None;
    }
    let repo_root = ws_root_from_rig(rig_dir);
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo_root)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!sha.is_empty()).then_some(sha)
}

fn format_refocus_task_text(packet: &Value) -> String {
    let t = &packet["task"];
    let id = t["id"].as_str().unwrap_or("");
    let status = t["status"].as_str().unwrap_or("");
    let title = t["title"].as_str().unwrap_or("");
    let head = packet["head_commit"].as_str().unwrap_or("none");
    let short_head: String = head.chars().take(12).collect();
    let audit = packet["last_audit_hash"].as_str().unwrap_or("none");
    let short_audit: String = audit.chars().take(12).collect();
    let paths: Vec<&str> = packet["claimed_paths"]
        .as_array()
        .map_or_else(Vec::new, |a| a.iter().filter_map(Value::as_str).take(6).collect());
    let traps: Vec<&str> = packet["active_traps"]
        .as_array()
        .map_or_else(Vec::new, |a| {
            a.iter()
                .filter_map(|v| v.get("id").and_then(Value::as_str))
                .take(5)
                .collect()
        });
    let mut lines = vec![
        format!("REFOCUS TASK | {id} [{status}] | head={short_head} audit={short_audit}"),
        format!("Title: {title}"),
        format!("Paths: {}", if paths.is_empty() { "none".to_string() } else { paths.join(", ") }),
        format!("Traps: {}", if traps.is_empty() { "none".to_string() } else { traps.join(", ") }),
    ];
    let joined = lines.join("\n");
    if joined.len() <= 1500 {
        return joined;
    }
    lines.truncate(3);
    lines.join("\n").chars().take(1500).collect()
}

fn run_refocus_task(
    rig_dir: &Path,
    task_id: &str,
    as_json: bool,
    no_git: bool,
    allow_personal: bool,
) -> Result<(), String> {
    let task = get_task(rig_dir, task_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("task not found: {task_id}"))?;
    if !allow_personal && is_private_scope_task(&task.team, task.tags.as_deref()) {
        return Err("Refusing personal-queue task without --allow-personal (airgap policy).".to_string());
    }
    let packet = json!({
        "task": {
            "id": task.id,
            "title": redact_sentinel_text(&task.title),
            "status": task.status,
            "claimed_by": task.claimed_by,
            "parent_id": task.parent_id,
        },
        "claimed_paths": load_claimed_paths(rig_dir, &task.id),
        "active_traps": load_active_trap_summaries(rig_dir),
        "last_audit_hash": load_last_audit_hash(rig_dir, &task.id),
        "head_commit": read_git_head_commit(rig_dir, no_git),
    });
    let text = if as_json {
        encode_json(&packet, false).map_err(|e| e.to_string())?
    } else {
        format_refocus_task_text(&packet)
    };
    write_stdout_line(&text).map_err(|e| e.to_string())
}

/// Emit `refocus [--no-git] [--json] [--task <ID> [--allow-personal]]`.
///
/// # Errors
/// Returns an error string on store, airgap, or stdout failure.
pub fn run_refocus(
    rig_dir: &Path,
    as_json: bool,
    no_git: bool,
    task: Option<&str>,
    allow_personal: bool,
) -> Result<(), String> {
    if let Some(task_id) = task {
        return run_refocus_task(rig_dir, task_id, as_json, no_git, allow_personal);
    }
    let filter = ListTasksFilter { active_only: true, ..ListTasksFilter::default() };
    let tasks = list_tasks(rig_dir, &filter).map_err(|e| e.to_string())?;
    let ordered = bucket_refocus_tasks(&tasks);
    let working = ordered.iter().filter(|t| t.status == "working").count();
    let review = ordered.iter().filter(|t| t.status == "review").count();
    let blocked = ordered.iter().filter(|t| t.status == "blocked").count();
    let todo = ordered.iter().filter(|t| t.status == "todo").count();
    let next_action = format_refocus_next_action(&ordered);
    if as_json {
        let abs_rig = std::fs::canonicalize(rig_dir).unwrap_or_else(|_| rig_dir.to_path_buf());
        let active: Vec<Value> = ordered
            .iter()
            .map(|t| json!({
                "id": t.id,
                "status": t.status,
                "title": t.title,
                "parent_id": t.parent_id,
                "claimed_by": t.claimed_by,
                "lease_until": t.lease_until,
            }))
            .collect();
        let payload = json!({
            "rig_dir": abs_rig.to_string_lossy().trim_start_matches("\\\\?\\"),
            "counts": { "working": working, "review": review, "blocked": blocked, "todo": todo, "total_active": ordered.len() },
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
    for t in &ordered {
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

fn classify_claim_error(msg: &str) -> &'static str {
    if msg.contains("Review backpressure active") {
        "REVIEW_BACKPRESSURE"
    } else if msg.contains("active lease held by") {
        "LEASE_CONFLICT"
    } else if msg.contains("task not found") {
        "TASK_NOT_FOUND"
    } else if msg.contains("non-claimable status") {
        "INVALID_STATUS"
    } else {
        "CAS_CONFLICT"
    }
}

const DEFAULT_EXECUTION_CONTRACT: [&str; 2] = [
    "Run tools directly without pre-call narration; report passes, failures, and blockers neutrally with file or command citations.",
    "Verify inputs, references, and tests before editing; stay within task scope and escalate ambiguity instead of guessing.",
];

fn validate_contract_array(items: &[Value]) -> Result<Option<Vec<String>>, String> {
    if items.is_empty() {
        return Ok(None);
    }
    if items.len() > 4 {
        return Err("Invalid execution_contract in rig.json: max 4 items".to_string());
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let s = item
            .as_str()
            .ok_or_else(|| "Invalid execution_contract in rig.json: item must be a non-empty printable string".to_string())?;
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err("Invalid execution_contract in rig.json: item must be a non-empty printable string".to_string());
        }
        if trimmed.chars().count() > 160 {
            return Err("Invalid execution_contract in rig.json: item exceeds 160 chars".to_string());
        }
        out.push(trimmed.to_string());
    }
    Ok(Some(out))
}

fn resolve_claim_execution_contract(rig_dir: &Path) -> Result<Option<Vec<String>>, String> {
    let rig_json = rig_dir.join("rig.json");
    let raw_text = match std::fs::read_to_string(&rig_json) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Invalid rig.json at {}: {e}", rig_json.display())),
    };
    let cfg: Value = serde_json::from_str(&raw_text)
        .map_err(|e| format!("Invalid rig.json at {}: {e}", rig_json.display()))?;
    let Some(val) = cfg.get("execution_contract") else {
        return Ok(None);
    };
    let default_lines = || DEFAULT_EXECUTION_CONTRACT.iter().map(|s| (*s).to_string()).collect();
    match val {
        Value::Null | Value::Bool(false) => Ok(None),
        Value::Bool(true) => Ok(Some(default_lines())),
        Value::String(s) if s.trim().eq_ignore_ascii_case("default") => Ok(Some(default_lines())),
        Value::String(_) => Err("Invalid execution_contract in rig.json: string value must be 'default'".to_string()),
        Value::Array(items) => validate_contract_array(items),
        _ => Err("Invalid execution_contract in rig.json: must be bool, 'default', or list of 1..4 strings".to_string()),
    }
}

fn emit_claim_error(opts: &TaskClaimArgs, raw_msg: &str) -> CliFailure {
    if opts.json {
        let reason = raw_msg.strip_prefix("lease conflict: ").unwrap_or(raw_msg);
        let payload = json!({
            "ok": false,
            "task_id": opts.id,
            "error_code": classify_claim_error(reason),
            "reason": reason,
        });
        if let Ok(text) = encode_json(&payload, false) {
            let _ = write_stdout_line(&text);
        }
        return CliFailure { code: 1, stderr_msg: None };
    }
    CliFailure::from(raw_msg.to_string())
}

fn emit_claim_success(
    rig_dir: &Path,
    opts: &TaskClaimArgs,
    contract: Option<&Vec<String>>,
    warnings: &[String],
) -> Result<(), CliFailure> {
    if opts.json {
        let claimed = get_task(rig_dir, &opts.id).ok().flatten();
        let mut payload = json!({
            "ok": true,
            "task_id": opts.id,
            "claimed_by": opts.agent,
            "lease_until": claimed.as_ref().and_then(|t| t.lease_until.clone()),
            "context_path": claimed.as_ref().and_then(|t| t.context_path.clone()),
        });
        if let Some(obj) = payload.as_object_mut() {
            if !opts.paths.is_empty() {
                obj.insert("claimed_paths".to_string(), json!(opts.paths));
            }
            if let Some(lines) = contract {
                obj.insert("execution_contract".to_string(), json!(lines));
            }
            if !warnings.is_empty() {
                obj.insert("warnings".to_string(), json!(warnings));
            }
        }
        let text = encode_json(&payload, false).map_err(|e| CliFailure::from(e.to_string()))?;
        return write_stdout_line(&text).map_err(|e| CliFailure::from(e.to_string()));
    }
    write_stdout_line(&format!("Task {} claimed by {}", opts.id, opts.agent))
        .map_err(|e| CliFailure::from(e.to_string()))?;
    for line in contract.into_iter().flatten() {
        write_stdout_line(&format!("- {line}")).map_err(|e| CliFailure::from(e.to_string()))?;
    }
    for warn in warnings {
        eprintln!("[WARN] {warn}");
    }
    Ok(())
}

/// Execute `task claim`.
///
/// # Errors
/// Returns a `CliFailure` on conflict, validation, or store error.
pub fn run_task_claim(rig_dir: &Path, opts: &TaskClaimArgs) -> Result<(), CliFailure> {
    let contract = resolve_claim_execution_contract(rig_dir).map_err(CliFailure::from)?;
    let clk = SystemClock;
    let req = ClaimWithPathsRequest {
        task_id: &opts.id,
        agent: &opts.agent,
        ttl_secs: opts.ttl,
        force_backpressure: opts.force_backpressure,
        claimed_paths: &opts.paths,
    };
    let warnings = match claim_task_with_paths(rig_dir, &req, &clk) {
        Ok(w) => w,
        Err(err) => return Err(emit_claim_error(opts, &err.to_string())),
    };
    emit_claim_success(rig_dir, opts, contract.as_ref(), &warnings)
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
