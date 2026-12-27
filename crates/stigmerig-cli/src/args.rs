//! Minimal hand-written CLI argument parser keeping binary compact and `--help <= 20 ms`.

use std::path::PathBuf;

/// Top-level parsed invocation for the `v0.19.0`/`v0.20.0` native CLI slice.
pub struct ParsedArgs {
    pub rig_dir: PathBuf,
    pub command: Command,
}

/// Supported native CLI subcommands.
pub enum Command {
    Help,
    Guide { json: bool },
    Refocus { json: bool },
    TaskList(TaskListArgs),
    TaskGet { id: String },
    TaskClaim(TaskClaimArgs),
    TaskReview(TaskReviewArgs),
    AuditVerify { json: bool },
    TrapsScan(TrapsScanArgs),
    SecretsScan(SecretsScanArgs),
    HealthScan(HealthScanArgs),
    HealthTopology(HealthTopologyArgs),
    GateChanged(GateChangedArgs),
}

/// Flags for `task list`.
#[derive(Default)]
pub struct TaskListArgs {
    pub status: Option<String>,
    pub parent: Option<String>,
    pub team: Option<String>,
    pub all: bool,
    pub json: bool,
    pub compact: bool,
}

/// Flags for `task claim`.
pub struct TaskClaimArgs {
    pub id: String,
    pub agent: String,
    pub ttl: u64,
    pub force_backpressure: bool,
    pub json: bool,
}

/// Flags for `task review`.
pub struct TaskReviewArgs {
    pub id: String,
    pub agent: String,
    pub summary: String,
}

/// Flags for `traps scan`.
#[derive(Default)]
pub struct TrapsScanArgs {
    pub root: Option<PathBuf>,
    pub json: bool,
    pub strict_dfa: bool,
}

/// Flags for `secrets scan`.
#[derive(Default)]
pub struct SecretsScanArgs {
    pub root: Option<PathBuf>,
    pub paths: Vec<PathBuf>,
    pub entropy: bool,
    pub max_files: Option<usize>,
    pub allow_large_root: bool,
    pub json: bool,
}

/// Flags for `health scan`.
#[derive(Default)]
pub struct HealthScanArgs {
    pub root: Option<PathBuf>,
    pub max_loc: Option<usize>,
    pub max_cc: Option<usize>,
    pub max_params: Option<usize>,
    pub min_clone_stmts: Option<usize>,
    pub json: bool,
}

/// Flags for `health topology`.
#[derive(Default)]
pub struct HealthTopologyArgs {
    pub root: Option<PathBuf>,
    pub include_lazy_imports: bool,
    pub fail_on_cycles: bool,
    pub max_fan_in: Option<usize>,
    pub json: bool,
}

/// Flags for `gate --changed`.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct GateChangedArgs {
    pub no_cache: bool,
    pub entropy: bool,
    pub strict_dfa: bool,
    pub task_id: Option<String>,
    pub json: bool,
}

fn next_val(iter: &mut std::vec::IntoIter<String>, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn parse_usize_flag(iter: &mut std::vec::IntoIter<String>, flag: &str) -> Result<usize, String> {
    let raw = next_val(iter, flag)?;
    raw.parse::<usize>()
        .map_err(|_| format!("invalid {flag}: {raw}"))
}

fn validate_rig_dir_str(flag: &str, raw: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty() || raw.chars().any(char::is_control) {
        return Err(format!(
            "{flag} must not be empty, whitespace, or contain control characters"
        ));
    }
    Ok(PathBuf::from(raw))
}

fn resolve_env_rig_dir() -> Result<PathBuf, String> {
    match std::env::var("STIGMERIG_ROOT") {
        Ok(val) => validate_rig_dir_str("STIGMERIG_ROOT", &val),
        Err(std::env::VarError::NotPresent) => Ok(PathBuf::from(".stigmerig")),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err("STIGMERIG_ROOT contains invalid UTF-8".to_string())
        }
    }
}

/// Parse command-line arguments from an iterator of strings (excluding argv[0]).
///
/// # Errors
/// Returns a concise diagnostic string on unknown commands or missing flags.
pub fn parse_args<I>(args: I) -> Result<ParsedArgs, String>
where
    I: IntoIterator<Item = String>,
{
    let mut explicit_rig: Option<PathBuf> = None;
    let mut rest = Vec::new();
    let mut it = args.into_iter().collect::<Vec<_>>().into_iter();
    while let Some(arg) = it.next() {
        if arg == "--rig-dir" {
            let val = next_val(&mut it, "--rig-dir")?;
            explicit_rig = Some(validate_rig_dir_str("--rig-dir", &val)?);
        } else if let Some(val) = arg.strip_prefix("--rig-dir=") {
            explicit_rig = Some(validate_rig_dir_str("--rig-dir", val)?);
        } else {
            rest.push(arg);
        }
    }
    let command = parse_command(rest)?;
    let rig_dir = match explicit_rig {
        Some(path) => path,
        None if matches!(command, Command::Help) => PathBuf::from(".stigmerig"),
        None => resolve_env_rig_dir()?,
    };
    Ok(ParsedArgs { rig_dir, command })
}

fn parse_command(rest: Vec<String>) -> Result<Command, String> {
    let Some(first) = rest.first().map(String::as_str) else {
        return Ok(Command::Help);
    };
    if first == "--help" || first == "-h" {
        return Ok(Command::Help);
    }
    let sub = rest.get(1).map(String::as_str);
    match first {
        "guide" => Ok(Command::Guide { json: rest.iter().any(|a| a == "--json") }),
        "refocus" => Ok(Command::Refocus { json: rest.iter().any(|a| a == "--json") }),
        "audit" if sub == Some("verify") => {
            Ok(Command::AuditVerify { json: rest.iter().any(|a| a == "--json") })
        }
        "task" => parse_task_subcommand(rest.into_iter().skip(1).collect()),
        "traps" if sub == Some("scan") => parse_traps_scan(rest.into_iter().skip(2).collect()),
        "secrets" if sub == Some("scan") => parse_secrets_scan(rest.into_iter().skip(2).collect()),
        "health" => parse_health_subcommand(rest.into_iter().skip(1).collect()),
        "gate" => parse_gate(rest.into_iter().skip(1).collect()),
        other => Err(format!("unsupported native command: {other}")),
    }
}

fn parse_task_subcommand(args: Vec<String>) -> Result<Command, String> {
    let mut it = args.into_iter();
    let Some(sub) = it.next() else {
        return Err("missing task subcommand".to_string());
    };
    match sub.as_str() {
        "list" => parse_task_list(it),
        "get" => parse_task_get(it),
        "claim" => parse_task_claim(it),
        "review" => parse_task_review(it),
        other => Err(format!("unsupported task subcommand: {other}")),
    }
}

fn parse_health_subcommand(args: Vec<String>) -> Result<Command, String> {
    let mut it = args.into_iter();
    let Some(sub) = it.next() else {
        return Err("missing health subcommand".to_string());
    };
    match sub.as_str() {
        "scan" => parse_health_scan(it),
        "topology" => parse_health_topology(it),
        other => Err(format!("unsupported health subcommand: {other}")),
    }
}

fn parse_task_list(mut it: std::vec::IntoIter<String>) -> Result<Command, String> {
    let mut opts = TaskListArgs::default();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--status" => opts.status = Some(next_val(&mut it, "--status")?),
            "--parent" => opts.parent = Some(next_val(&mut it, "--parent")?),
            "--team" => opts.team = Some(next_val(&mut it, "--team")?),
            "--all" => opts.all = true,
            "--json" | "--raw" => opts.json = true,
            "--compact" => opts.compact = true,
            _ => {}
        }
    }
    Ok(Command::TaskList(opts))
}

fn parse_task_get(mut it: std::vec::IntoIter<String>) -> Result<Command, String> {
    let mut id = None;
    while let Some(arg) = it.next() {
        if arg == "--id" {
            id = Some(next_val(&mut it, "--id")?);
        } else if let Some(v) = arg.strip_prefix("--id=") {
            id = Some(v.to_string());
        }
    }
    Ok(Command::TaskGet { id: id.ok_or("task get requires --id")? })
}

fn parse_task_claim(mut it: std::vec::IntoIter<String>) -> Result<Command, String> {
    let mut id = None;
    let mut agent = None;
    let mut ttl = 1800_u64;
    let mut force_backpressure = false;
    let mut json = false;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--id" => id = Some(next_val(&mut it, "--id")?),
            "--agent" => agent = Some(next_val(&mut it, "--agent")?),
            "--ttl" => {
                let raw = next_val(&mut it, "--ttl")?;
                ttl = raw.parse::<u64>().map_err(|_| format!("invalid --ttl: {raw}"))?;
            }
            "--force-backpressure" => force_backpressure = true,
            "--json" => json = true,
            _ => {}
        }
    }
    Ok(Command::TaskClaim(TaskClaimArgs {
        id: id.ok_or("task claim requires --id")?,
        agent: agent.ok_or("task claim requires --agent")?,
        ttl,
        force_backpressure,
        json,
    }))
}

fn parse_task_review(mut it: std::vec::IntoIter<String>) -> Result<Command, String> {
    let mut id = None;
    let mut agent = None;
    let mut summary = None;
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--id" => id = Some(next_val(&mut it, "--id")?),
            "--agent" => agent = Some(next_val(&mut it, "--agent")?),
            "--summary" => summary = Some(next_val(&mut it, "--summary")?),
            _ => {}
        }
    }
    Ok(Command::TaskReview(TaskReviewArgs {
        id: id.ok_or("task review requires --id")?,
        agent: agent.ok_or("task review requires --agent")?,
        summary: summary.ok_or("task review requires --summary")?,
    }))
}

fn parse_traps_scan(args: Vec<String>) -> Result<Command, String> {
    let mut opts = TrapsScanArgs::default();
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--root" => opts.root = Some(PathBuf::from(next_val(&mut it, "--root")?)),
            "--json" => opts.json = true,
            "--strict-dfa" => opts.strict_dfa = true,
            _ => {}
        }
    }
    Ok(Command::TrapsScan(opts))
}

fn consume_secrets_paths(it: &mut std::vec::IntoIter<String>, opts: &mut SecretsScanArgs) {
    for next in it.by_ref() {
        if next.starts_with('-') {
            match next.as_str() {
                "--entropy" => opts.entropy = true,
                "--json" => opts.json = true,
                "--allow-large-root" => opts.allow_large_root = true,
                _ => {}
            }
            return;
        }
        opts.paths.push(PathBuf::from(next));
    }
}

fn parse_secrets_scan(args: Vec<String>) -> Result<Command, String> {
    let mut opts = SecretsScanArgs::default();
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--root" => opts.root = Some(PathBuf::from(next_val(&mut it, "--root")?)),
            "--paths" => consume_secrets_paths(&mut it, &mut opts),
            "--entropy" => opts.entropy = true,
            "--max-files" => opts.max_files = Some(parse_usize_flag(&mut it, "--max-files")?),
            "--allow-large-root" => opts.allow_large_root = true,
            "--json" => opts.json = true,
            _ => {}
        }
    }
    Ok(Command::SecretsScan(opts))
}

fn parse_health_scan(mut it: std::vec::IntoIter<String>) -> Result<Command, String> {
    let mut opts = HealthScanArgs::default();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--root" => opts.root = Some(PathBuf::from(next_val(&mut it, "--root")?)),
            "--max-loc" => opts.max_loc = Some(parse_usize_flag(&mut it, "--max-loc")?),
            "--max-cc" => opts.max_cc = Some(parse_usize_flag(&mut it, "--max-cc")?),
            "--max-params" => opts.max_params = Some(parse_usize_flag(&mut it, "--max-params")?),
            "--min-clone-stmts" => {
                opts.min_clone_stmts = Some(parse_usize_flag(&mut it, "--min-clone-stmts")?);
            }
            "--json" => opts.json = true,
            _ => {}
        }
    }
    Ok(Command::HealthScan(opts))
}

fn parse_health_topology(mut it: std::vec::IntoIter<String>) -> Result<Command, String> {
    let mut opts = HealthTopologyArgs::default();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--root" => opts.root = Some(PathBuf::from(next_val(&mut it, "--root")?)),
            "--include-lazy-imports" => opts.include_lazy_imports = true,
            "--fail-on-cycles" => opts.fail_on_cycles = true,
            "--max-fan-in" => opts.max_fan_in = Some(parse_usize_flag(&mut it, "--max-fan-in")?),
            "--json" => opts.json = true,
            _ => {}
        }
    }
    Ok(Command::HealthTopology(opts))
}

fn parse_gate(args: Vec<String>) -> Result<Command, String> {
    let mut opts = GateChangedArgs::default();
    let mut has_changed = false;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--changed" => has_changed = true,
            "--no-cache" => opts.no_cache = true,
            "--entropy" => opts.entropy = true,
            "--strict-dfa" => opts.strict_dfa = true,
            "--task-id" => opts.task_id = Some(next_val(&mut it, "--task-id")?),
            "--json" => opts.json = true,
            _ => {}
        }
    }
    if !has_changed {
        return Err("native gate requires --changed".to_string());
    }
    Ok(Command::GateChanged(opts))
}

#[cfg(test)]
mod env_tests {
    use super::{parse_args, validate_rig_dir_str};

    #[test]
    fn rejects_empty_whitespace_and_control_rig_dirs() {
        for bad in ["", " \t\n ", "a\0b", "bad\npath"] {
            assert!(validate_rig_dir_str("STIGMERIG_ROOT", bad).is_err());
            let parsed = parse_args(["--rig-dir".to_string(), bad.to_string(), "task".to_string(), "list".to_string()]);
            assert!(parsed.is_err());
        }
        assert!(validate_rig_dir_str("STIGMERIG_ROOT", ".stigmerig").is_ok());
    }
}
