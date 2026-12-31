//! Standalone native binary entrypoint for `stigmerig-cli`.

use _stigmerig_rust::args::{parse_args, Command};
use _stigmerig_rust::commands::{
    run_audit_verify, run_gate, run_guide, run_health_scan, run_health_topology, run_help,
    run_refocus, run_secrets_scan, run_task_claim, run_task_get, run_task_list, run_task_review,
    run_traps_scan, CliFailure,
};
use _stigmerig_rust::format::write_stderr_line;
use _stigmerig_rust::hook::run_hook_pre_tool;
use std::process::ExitCode;
use std::time::Instant;

fn dispatch_core(rig_dir: &std::path::Path, cmd: Command, timing: bool, t0: Instant, startup_parse_ms: f64) -> Result<(), CliFailure> {
    match cmd {
        Command::Help => run_help().map_err(CliFailure::from),
        Command::Guide { json } => run_guide(rig_dir, json).map_err(CliFailure::from),
        Command::Refocus { json, no_git, task, allow_personal } => {
            run_refocus(rig_dir, json, no_git, task.as_deref(), allow_personal).map_err(CliFailure::from)
        }
        Command::TaskList(opts) => {
            run_task_list(rig_dir, &opts, timing, t0, startup_parse_ms).map_err(CliFailure::from)
        }
        Command::TaskGet { id } => run_task_get(rig_dir, &id).map_err(CliFailure::from),
        Command::TaskClaim(opts) => run_task_claim(rig_dir, &opts),
        Command::TaskReview(opts) => run_task_review(rig_dir, &opts).map_err(CliFailure::from),
        Command::AuditVerify { json } => run_audit_verify(rig_dir, json).map_err(CliFailure::from),
        other => dispatch_scan_or_hook(rig_dir, other),
    }
}

fn dispatch_scan_or_hook(rig_dir: &std::path::Path, cmd: Command) -> Result<(), CliFailure> {
    match cmd {
        Command::TrapsScan(opts) => run_traps_scan(rig_dir, &opts),
        Command::SecretsScan(opts) => run_secrets_scan(rig_dir, &opts),
        Command::HealthScan(opts) => run_health_scan(rig_dir, &opts),
        Command::HealthTopology(opts) => run_health_topology(rig_dir, &opts),
        Command::GateChanged(opts) => run_gate(rig_dir, &opts),
        Command::HookPreTool(opts) => run_hook_pre_tool(rig_dir, &opts),
        _ => Err(CliFailure::from("internal dispatch mismatch".to_string())),
    }
}

fn dispatch() -> Result<(), CliFailure> {
    let t0 = Instant::now();
    let timing = std::env::var("STIGMERIG_TIMING").as_deref() == Ok("1");
    let parsed = parse_args(std::env::args().skip(1))?;
    let startup_parse_ms = t0.elapsed().as_secs_f64() * 1000.0;
    dispatch_core(&parsed.rig_dir, parsed.command, timing, t0, startup_parse_ms)
}

fn main() -> ExitCode {
    match dispatch() {
        Ok(()) => ExitCode::SUCCESS,
        Err(fail) => {
            if let Some(msg) = fail.stderr_msg {
                write_stderr_line(&format!("error: {msg}"));
            }
            ExitCode::from(fail.code)
        }
    }
}
