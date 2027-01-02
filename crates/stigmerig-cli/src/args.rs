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
    Refocus {
        json: bool,
        no_git: bool,
        task: Option<String>,
        allow_personal: bool,
    },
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
    HookPreTool(HookPreToolArgs),
}

/// Visibility scope for private `personal`-queue tasks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PersonalScope {
    #[default]
    Exclude,
    Include,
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
    pub personal_scope: PersonalScope,
}

/// Flags for `task claim`.
pub struct TaskClaimArgs {
    pub id: String,
    pub agent: String,
    pub ttl: u64,
    pub force_backpressure: bool,
    pub json: bool,
    pub paths: Vec<String>,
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

/// Flags for `hook pre-tool`.
pub struct HookPreToolArgs {
    pub client: String,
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
        "refocus" => parse_refocus(rest.into_iter().skip(1).collect()),
        "audit" if sub == Some("verify") => {
            Ok(Command::AuditVerify { json: rest.iter().any(|a| a == "--json") })
        }
        "task" => parse_task_subcommand(rest.into_iter().skip(1).collect()),
        _ => parse_scan_or_hook(rest),
    }
}

fn parse_scan_or_hook(rest: Vec<String>) -> Result<Command, String> {
    let first = rest.first().map_or("", String::as_str);
    let sub = rest.get(1).map(String::as_str);
    match first {
        "traps" if sub == Some("scan") => parse_traps_scan(rest.into_iter().skip(2).collect()),
        "secrets" if sub == Some("scan") => parse_secrets_scan(rest.into_iter().skip(2).collect()),
        "health" => parse_health_subcommand(rest.into_iter().skip(1).collect()),
        "gate" => parse_gate(rest.into_iter().skip(1).collect()),
        "hook" if sub == Some("pre-tool") => {
            parse_hook_pre_tool(rest.into_iter().skip(2).collect())
        }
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
            "--allow-personal" => opts.personal_scope = PersonalScope::Include,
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

fn apply_task_claim_flag(
    arg: &str,
    it: &mut std::vec::IntoIter<String>,
    opts: &mut TaskClaimArgs,
    has_id: &mut bool,
    has_agent: &mut bool,
) -> Result<(), String> {
    match arg {
        "--id" => {
            opts.id = next_val(it, "--id")?;
            *has_id = true;
        }
        "--agent" => {
            opts.agent = next_val(it, "--agent")?;
            *has_agent = true;
        }
        "--ttl" => {
            let raw = next_val(it, "--ttl")?;
            opts.ttl = raw.parse::<u64>().map_err(|_| format!("invalid --ttl: {raw}"))?;
        }
        "--paths" => opts.paths.push(next_val(it, "--paths")?),
        "--force-backpressure" => opts.force_backpressure = true,
        "--json" => opts.json = true,
        other => {
            if let Some(v) = other.strip_prefix("--paths=") {
                opts.paths.push(v.to_string());
            }
        }
    }
    Ok(())
}

fn parse_task_claim(mut it: std::vec::IntoIter<String>) -> Result<Command, String> {
    let mut opts = TaskClaimArgs {
        id: String::new(),
        agent: String::new(),
        ttl: 1800_u64,
        force_backpressure: false,
        json: false,
        paths: Vec::new(),
    };
    let (mut has_id, mut has_agent) = (false, false);
    while let Some(arg) = it.next() {
        apply_task_claim_flag(&arg, &mut it, &mut opts, &mut has_id, &mut has_agent)?;
    }
    if !has_id {
        return Err("task claim requires --id".to_string());
    }
    if !has_agent {
        return Err("task claim requires --agent".to_string());
    }
    Ok(Command::TaskClaim(opts))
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

fn parse_refocus(args: Vec<String>) -> Result<Command, String> {
    let mut json = false;
    let mut no_git = false;
    let mut allow_personal = false;
    let mut task = None;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        if arg == "--json" {
            json = true;
        } else if arg == "--no-git" {
            no_git = true;
        } else if arg == "--allow-personal" {
            allow_personal = true;
        } else if arg == "--task" {
            task = Some(next_val(&mut it, "--task")?);
        } else if let Some(val) = arg.strip_prefix("--task=") {
            task = Some(val.to_string());
        }
    }
    Ok(Command::Refocus {
        json,
        no_git,
        task,
        allow_personal,
    })
}

fn parse_hook_pre_tool(args: Vec<String>) -> Result<Command, String> {
    let mut client = "generic".to_string();
    let mut json = false;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        if arg == "--client" {
            client = next_val(&mut it, "--client")?;
        } else if let Some(val) = arg.strip_prefix("--client=") {
            client = val.to_string();
        } else if arg == "--json" {
            json = true;
        }
    }
    Ok(Command::HookPreTool(HookPreToolArgs { client, json }))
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
