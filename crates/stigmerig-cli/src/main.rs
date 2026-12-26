//! Standalone native binary entrypoint for `stigmerig-cli`.

use _stigmerig_rust::args::{parse_args, Command};
use _stigmerig_rust::commands::{
    run_audit_verify, run_guide, run_help, run_refocus, run_task_claim, run_task_get,
    run_task_list, run_task_review,
};
use _stigmerig_rust::format::write_stderr_line;
use std::process::ExitCode;
use std::time::Instant;

fn dispatch() -> Result<(), String> {
    let t0 = Instant::now();
    let timing = std::env::var("STIGMERIG_TIMING").as_deref() == Ok("1");
    let parsed = parse_args(std::env::args().skip(1))?;
    let startup_parse_ms = t0.elapsed().as_secs_f64() * 1000.0;
    match parsed.command {
        Command::Help => run_help(),
        Command::Guide { json } => run_guide(&parsed.rig_dir, json),
        Command::Refocus { json } => run_refocus(&parsed.rig_dir, json),
        Command::TaskList(opts) => {
            run_task_list(&parsed.rig_dir, &opts, timing, t0, startup_parse_ms)
        }
        Command::TaskGet { id } => run_task_get(&parsed.rig_dir, &id),
        Command::TaskClaim(opts) => run_task_claim(&parsed.rig_dir, &opts),
        Command::TaskReview(opts) => run_task_review(&parsed.rig_dir, &opts),
        Command::AuditVerify { json } => run_audit_verify(&parsed.rig_dir, json),
    }
}

fn main() -> ExitCode {
    match dispatch() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            write_stderr_line(&format!("error: {msg}"));
            ExitCode::from(1)
        }
    }
}
