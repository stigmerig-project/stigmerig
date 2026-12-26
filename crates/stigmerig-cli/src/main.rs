//! Standalone native binary entrypoint for `stigmerig-cli`.

use _stigmerig_rust::args::{parse_args, Command};
use _stigmerig_rust::commands::{
    run_audit_verify, run_gate, run_guide, run_health_scan, run_health_topology, run_help,
    run_refocus, run_secrets_scan, run_task_claim, run_task_get, run_task_list, run_task_review,
    run_traps_scan, CliFailure,
};
use _stigmerig_rust::format::write_stderr_line;
use std::process::ExitCode;
use std::time::Instant;

fn dispatch() -> Result<(), CliFailure> {
    let t0 = Instant::now();
    let timing = std::env::var("STIGMERIG_TIMING").as_deref() == Ok("1");
    let parsed = parse_args(std::env::args().skip(1))?;
    let startup_parse_ms = t0.elapsed().as_secs_f64() * 1000.0;
    match parsed.command {
        Command::Help => run_help().map_err(CliFailure::from),
        Command::Guide { json } => run_guide(&parsed.rig_dir, json).map_err(CliFailure::from),
        Command::Refocus { json } => run_refocus(&parsed.rig_dir, json).map_err(CliFailure::from),
        Command::TaskList(opts) => {
            run_task_list(&parsed.rig_dir, &opts, timing, t0, startup_parse_ms)
                .map_err(CliFailure::from)
        }
        Command::TaskGet { id } => run_task_get(&parsed.rig_dir, &id).map_err(CliFailure::from),
        Command::TaskClaim(opts) => {
            run_task_claim(&parsed.rig_dir, &opts).map_err(CliFailure::from)
        }
        Command::TaskReview(opts) => {
            run_task_review(&parsed.rig_dir, &opts).map_err(CliFailure::from)
        }
        Command::AuditVerify { json } => {
            run_audit_verify(&parsed.rig_dir, json).map_err(CliFailure::from)
        }
        Command::TrapsScan(opts) => run_traps_scan(&parsed.rig_dir, &opts),
        Command::SecretsScan(opts) => run_secrets_scan(&parsed.rig_dir, &opts),
        Command::HealthScan(opts) => run_health_scan(&parsed.rig_dir, &opts),
        Command::HealthTopology(opts) => run_health_topology(&parsed.rig_dir, &opts),
        Command::GateChanged(opts) => run_gate(&parsed.rig_dir, &opts),
    }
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
