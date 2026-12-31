//! Sub-35ms `hook pre-tool` evaluator with canonical path checks and WORM audit logging.

use crate::args::HookPreToolArgs;
use crate::commands::CliFailure;
use crate::format::write_stdout_line;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use stigmerig_domain::security::{
    classify_protected_path, classify_shell_command, redact_sentinel_path, ProtectedMatch,
};
use stigmerig_domain::Clock;
use stigmerig_store::{append_coupled_audit, open_readonly, run_coupled_tx, AuditAppendSpec, SystemClock};

const MAX_STDIN_BYTES: usize = 65_536;
const SENTINEL_REDACTED: &str = "[REDACTED_SENTINEL_PATH]";

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

struct HookPolicy {
    enforce_test_lock: bool,
    exclude_globs: Vec<String>,
    extra_globs: Vec<String>,
}

fn load_hook_policy(rig_dir: &Path) -> HookPolicy {
    let raw = std::fs::read_to_string(rig_dir.join("rig.json")).ok();
    let cfg = raw
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_else(|| json!({}));
    let enforce_test_lock = cfg
        .get("enforce_test_lock")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let exclude_globs = string_array(cfg.get("test_lock_exclude_globs"));
    let extra_globs = cfg
        .get("hook_guard")
        .and_then(|hg| string_array_opt(hg.get("protected_globs")))
        .unwrap_or_default();
    HookPolicy {
        enforce_test_lock,
        exclude_globs,
        extra_globs,
    }
}

fn string_array(val: Option<&Value>) -> Vec<String> {
    string_array_opt(val).unwrap_or_default()
}

fn string_array_opt(val: Option<&Value>) -> Option<Vec<String>> {
    let arr = val?.as_array()?;
    Some(
        arr.iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect(),
    )
}

fn resolve_base_dir(rig_dir: &Path) -> PathBuf {
    if let Some(parent) = rig_dir.parent() {
        if !parent.as_os_str().is_empty() {
            return parent.to_path_buf();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn read_bounded_stdin() -> Result<String, (&'static str, &'static str)> {
    let mut buf = Vec::with_capacity(1024);
    let stdin = std::io::stdin();
    let mut limited = stdin.lock().take((MAX_STDIN_BYTES + 1) as u64);
    if limited.read_to_end(&mut buf).is_err() {
        return Err(("HOOK_STDIN_READ_ERROR", "failed to read hook payload from stdin"));
    }
    if buf.len() > MAX_STDIN_BYTES {
        return Err(("HOOK_STDIN_TOO_LARGE", "hook payload exceeds 65536 byte limit"));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| ("HOOK_INVALID_UTF8", "hook payload is not valid UTF-8"))?;
    if text.trim().is_empty() {
        return Err(("HOOK_EMPTY_STDIN", "hook payload is empty"));
    }
    Ok(text)
}

fn is_write_tool(name: &str) -> bool {
    matches!(
        name,
        "Edit"
            | "Write"
            | "MultiEdit"
            | "NotebookEdit"
            | "edit_file"
            | "write_file"
            | "write_to_file"
            | "replace_file_content"
            | "StrReplace"
            | "ApplyPatch"
    )
}

fn is_shell_tool(name: &str) -> bool {
    matches!(
        name,
        "Bash" | "Shell" | "run_command" | "Terminal" | "execute_command"
    )
}

fn push_path_keys(obj: &serde_json::Map<String, Value>, out: &mut Vec<String>) {
    for key in ["file_path", "path", "TargetFile", "Path"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            if !s.is_empty() {
                out.push(s.to_string());
            }
        }
    }
}

fn extract_write_targets(payload: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let input = payload
        .get("tool_input")
        .or_else(|| payload.get("input"))
        .and_then(Value::as_object);
    let Some(obj) = input else {
        return out;
    };
    push_path_keys(obj, &mut out);
    if let Some(paths) = obj.get("paths").and_then(Value::as_array) {
        for item in paths {
            if let Some(s) = item.as_str() {
                out.push(s.to_string());
            }
        }
    }
    if let Some(edits) = obj.get("edits").and_then(Value::as_array) {
        for edit in edits {
            if let Some(eobj) = edit.as_object() {
                push_path_keys(eobj, &mut out);
            }
        }
    }
    out
}

fn extract_shell_command(payload: &Value) -> Option<String> {
    let obj = payload
        .get("tool_input")
        .or_else(|| payload.get("input"))
        .and_then(Value::as_object)?;
    for key in ["command", "CommandLine", "cmd"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            return Some(s.to_string());
        }
    }
    None
}

fn is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

fn strip_verbatim(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    if let Some(rest) = s.strip_prefix("//?/") {
        rest.to_string()
    } else {
        s
    }
}

fn check_no_symlink_components(candidate: &Path) -> Result<(), ProtectedMatch> {
    let mut cur = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => continue,
            Component::ParentDir => cur.push(".."),
            Component::Normal(part) => cur.push(part),
        }
        if let Ok(meta) = std::fs::symlink_metadata(&cur) {
            if is_reparse_or_symlink(&meta) {
                return Err(ProtectedMatch {
                    code: "HOOK_SYMLINK_BLOCKED",
                    reason: "symlink or reparse point in target path is blocked",
                    is_sentinel: false,
                });
            }
        }
    }
    Ok(())
}

fn canonicalize_deepest(candidate: &Path) -> PathBuf {
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = candidate.to_path_buf();
    loop {
        if let Ok(canon) = std::fs::canonicalize(&probe) {
            let mut full = canon;
            for part in suffix.into_iter().rev() {
                full.push(part);
            }
            return full;
        }
        match probe.file_name() {
            Some(name) => {
                suffix.push(name.to_os_string());
                if !probe.pop() {
                    break;
                }
            }
            None => break,
        }
    }
    candidate.to_path_buf()
}

fn relative_if_under(resolved: &str, base: &str) -> String {
    let r_low = resolved.to_lowercase();
    let b_low = base.trim_end_matches('/').to_lowercase();
    let prefix = format!("{b_low}/");
    if r_low.starts_with(&prefix) {
        resolved.get(prefix.len()..).unwrap_or(resolved).to_string()
    } else {
        resolved.to_string()
    }
}

fn check_fs_and_canonical(
    raw_target: &str,
    base_dir: &Path,
    policy: &HookPolicy,
    agent: &str,
) -> Option<ProtectedMatch> {
    let rel = Path::new(raw_target);
    let candidate = if rel.is_absolute() {
        rel.to_path_buf()
    } else {
        base_dir.join(rel)
    };
    if let Err(blocked) = check_no_symlink_components(&candidate) {
        return Some(blocked);
    }
    let resolved = strip_verbatim(&canonicalize_deepest(&candidate));
    let base_canon = strip_verbatim(&canonicalize_deepest(base_dir));
    let check_path = relative_if_under(&resolved, &base_canon);
    classify_protected_path(
        &check_path,
        policy.enforce_test_lock,
        agent,
        &policy.exclude_globs,
        &policy.extra_globs,
    )
}

fn record_denied_audit(
    rig_dir: &Path,
    client: &str,
    tool_name: &str,
    agent: &str,
    hit: &ProtectedMatch,
    raw_target: &str,
) {
    if !rig_dir.join("queue.db").is_file() || !rig_dir.join("audit.db").is_file() {
        return;
    }
    let safe_target = if hit.is_sentinel {
        SENTINEL_REDACTED.to_string()
    } else {
        redact_sentinel_path(raw_target)
    };
    let payload_json = json!({
        "client": client,
        "tool_name": tool_name,
        "code": hit.code,
        "target": safe_target,
    })
    .to_string();
    let ts = SystemClock.now_utc_iso();
    let actor = if agent.is_empty() { "hook-guard" } else { agent };
    let _ = run_coupled_tx(rig_dir, |conn| {
        let spec = AuditAppendSpec {
            timestamp: &ts,
            task_id: "HOOK-PRETOOL",
            action: "hook_pretool_denied",
            agent: actor,
            verification_status: "denied",
            payload_json: &payload_json,
        };
        let _ = append_coupled_audit(conn, &spec)?;
        Ok(Some(()))
    });
}

fn deny_response(client: &str, code: &str, reason: &str) -> CliFailure {
    let fix = match code {
        "HOOK_TEST_LOCK" => "Fix: route test edits to unit_tester or adjust test_lock_exclude_globs in rig.json.",
        "HOOK_SENTINEL_PATH" => "Fix: never access sentinel-protected paths; stay inside task scope.",
        "HOOK_RIG_PROTECTED" | "HOOK_CONFIG_PROTECTED" => {
            "Fix: use StigmeRig CLI commands instead of editing control files directly."
        }
        "HOOK_SYMLINK_BLOCKED" => "Fix: target a regular file path without symlinks or reparse points.",
        _ => "Fix: pass a valid JSON hook payload targeting an unprotected repository path.",
    };
    let out = json!({
        "ok": false,
        "decision": "deny",
        "code": code,
        "reason": reason,
        "fix": fix,
        "client": client,
    });
    let _ = write_stdout_line(&out.to_string());
    CliFailure {
        code: 2,
        stderr_msg: None,
    }
}

fn allow_response(client: &str, warnings: &[String]) -> Result<(), CliFailure> {
    let out = json!({
        "ok": true,
        "decision": "allow",
        "warnings": warnings,
        "client": client,
    });
    write_stdout_line(&out.to_string()).map_err(|e| CliFailure::from(format!("stdout failed: {e}")))
}

fn norm_overlap_path(raw: &str) -> String {
    raw.replace('\\', "/")
        .trim_start_matches("./")
        .to_lowercase()
}

fn collect_overlap_warnings(rig_dir: &Path, targets: &[String]) -> Vec<String> {
    if targets.is_empty() || !rig_dir.join("queue.db").is_file() {
        return Vec::new();
    }
    let Ok(conn) = open_readonly(rig_dir, &rig_dir.join("queue.db")) else {
        return Vec::new();
    };
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, COALESCE(claimed_by, 'unknown'), claimed_paths_json \
         FROM tasks WHERE status = 'working' AND claimed_paths_json IS NOT NULL",
    ) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    }) else {
        return Vec::new();
    };
    let norm_targets: Vec<String> = targets.iter().map(|t| norm_overlap_path(t)).collect();
    let mut warnings = Vec::new();
    for item in rows.flatten() {
        let (task_id, claimed_by, paths_json) = item;
        let Ok(claimed) = serde_json::from_str::<Vec<String>>(&paths_json) else {
            continue;
        };
        let overlaps = claimed.iter().any(|cp| {
            let nc = norm_overlap_path(cp);
            norm_targets.iter().any(|nt| nt == &nc)
        });
        if overlaps {
            warnings.push(format!(
                "path overlaps active task {task_id} claimed by {claimed_by}"
            ));
        }
    }
    warnings
}

fn extract_agent(payload: &Value) -> String {
    payload
        .get("agent")
        .and_then(Value::as_str)
        .or_else(|| {
            payload
                .get("tool_input")
                .and_then(|ti| ti.get("agent"))
                .and_then(Value::as_str)
        })
        .map(String::from)
        .or_else(|| std::env::var("STIGMERIG_AGENT").ok())
        .unwrap_or_default()
}

fn evaluate_write_tool(
    rig_dir: &Path,
    client: &str,
    tool_name: &str,
    agent: &str,
    policy: &HookPolicy,
    payload: &Value,
) -> Result<(), CliFailure> {
    let targets = extract_write_targets(payload);
    let base_dir = resolve_base_dir(rig_dir);
    for target in &targets {
        let hit = classify_protected_path(
            target,
            policy.enforce_test_lock,
            agent,
            &policy.exclude_globs,
            &policy.extra_globs,
        )
        .or_else(|| check_fs_and_canonical(target, &base_dir, policy, agent));
        if let Some(m) = hit {
            record_denied_audit(rig_dir, client, tool_name, agent, &m, target);
            return Err(deny_response(client, m.code, m.reason));
        }
    }
    let warnings = collect_overlap_warnings(rig_dir, &targets);
    allow_response(client, &warnings)
}

fn evaluate_shell_tool(
    rig_dir: &Path,
    client: &str,
    tool_name: &str,
    agent: &str,
    policy: &HookPolicy,
    payload: &Value,
) -> Result<(), CliFailure> {
    if let Some(cmd) = extract_shell_command(payload) {
        if let Some(m) = classify_shell_command(
            &cmd,
            policy.enforce_test_lock,
            agent,
            &policy.exclude_globs,
            &policy.extra_globs,
        ) {
            record_denied_audit(rig_dir, client, tool_name, agent, &m, &cmd);
            return Err(deny_response(client, m.code, m.reason));
        }
    }
    allow_response(client, &[])
}

/// Execute `stigmerig hook pre-tool`.
///
/// # Errors
/// Returns [`CliFailure`] with exit code `2` on fail-closed deny decisions.
pub fn run_hook_pre_tool(rig_dir: &Path, args: &HookPreToolArgs) -> Result<(), CliFailure> {
    let client = args.client.as_str();
    let raw_stdin = match read_bounded_stdin() {
        Ok(s) => s,
        Err((code, reason)) => return Err(deny_response(client, code, reason)),
    };
    let Ok(payload) = serde_json::from_str::<Value>(&raw_stdin) else {
        return Err(deny_response(client, "HOOK_MALFORMED_JSON", "hook payload is not valid JSON"));
    };
    let Some(tool_name) = payload.get("tool_name").and_then(Value::as_str) else {
        return Err(deny_response(client, "HOOK_MISSING_TOOL", "hook payload missing string tool_name"));
    };
    let agent = extract_agent(&payload);
    let policy = load_hook_policy(rig_dir);
    if is_write_tool(tool_name) {
        return evaluate_write_tool(rig_dir, client, tool_name, &agent, &policy, &payload);
    }
    if is_shell_tool(tool_name) {
        return evaluate_shell_tool(rig_dir, client, tool_name, &agent, &policy, &payload);
    }
    allow_response(client, &[])
}
