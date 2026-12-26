//! Minimal hand-written CLI argument parser keeping binary `< 2 MB` and `--help <= 20 ms`.

use std::path::PathBuf;

/// Top-level parsed invocation for the `v0.19.0` native CLI slice.
pub struct ParsedArgs {
    pub rig_dir: PathBuf,
    pub command: Command,
}

/// Supported `v0.19.0` native CLI subcommands.
pub enum Command {
    Help,
    Guide { json: bool },
    Refocus { json: bool },
    TaskList(TaskListArgs),
    TaskGet { id: String },
    TaskClaim(TaskClaimArgs),
    TaskReview(TaskReviewArgs),
    AuditVerify { json: bool },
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

fn next_val(iter: &mut std::vec::IntoIter<String>, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("{flag} requires a value"))
}

/// Parse command-line arguments from an iterator of strings (excluding argv[0]).
///
/// # Errors
/// Returns a concise diagnostic string on unknown commands or missing flags.
pub fn parse_args<I>(args: I) -> Result<ParsedArgs, String>
where
    I: IntoIterator<Item = String>,
{
    let mut rig_dir = std::env::var_os("STIGMERIG_ROOT")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from(".stigmerig"), PathBuf::from);
    let mut rest = Vec::new();
    let mut it = args.into_iter().collect::<Vec<_>>().into_iter();
    while let Some(arg) = it.next() {
        if arg == "--rig-dir" {
            rig_dir = PathBuf::from(next_val(&mut it, "--rig-dir")?);
        } else if let Some(val) = arg.strip_prefix("--rig-dir=") {
            rig_dir = PathBuf::from(val);
        } else {
            rest.push(arg);
        }
    }
    let command = parse_command(rest)?;
    Ok(ParsedArgs { rig_dir, command })
}

fn parse_command(rest: Vec<String>) -> Result<Command, String> {
    let Some(first) = rest.first().map(String::as_str) else {
        return Ok(Command::Help);
    };
    if first == "--help" || first == "-h" {
        return Ok(Command::Help);
    }
    match first {
        "guide" => Ok(Command::Guide { json: rest.iter().any(|a| a == "--json") }),
        "refocus" => Ok(Command::Refocus { json: rest.iter().any(|a| a == "--json") }),
        "audit" if rest.get(1).map(String::as_str) == Some("verify") => {
            Ok(Command::AuditVerify { json: rest.iter().any(|a| a == "--json") })
        }
        "task" => parse_task_subcommand(rest.into_iter().skip(1).collect()),
        other => Err(format!("unsupported native command: {other}")),
    }
}

fn parse_task_subcommand(args: Vec<String>) -> Result<Command, String> {
    let mut it = args.into_iter();
    let Some(sub) = it.next() else {
        return Err("missing task subcommand".to_string());
    };
    let tail = it.collect::<Vec<_>>().into_iter();
    match sub.as_str() {
        "list" => parse_task_list(tail),
        "get" => parse_task_get(tail),
        "claim" => parse_task_claim(tail),
        "review" => parse_task_review(tail),
        other => Err(format!("unsupported task subcommand: {other}")),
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
