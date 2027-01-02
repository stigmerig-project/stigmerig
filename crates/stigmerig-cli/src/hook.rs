//! Sub-35ms `hook pre-tool` evaluator with canonical path checks and WORM audit logging.

use crate::args::HookPreToolArgs;
use crate::commands::CliFailure;
use crate::format::write_stdout_line;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use stigmerig_domain::security::{
    classify_hook_tool_kind, classify_protected_path, classify_read_path, classify_shell_command,
    redact_sentinel_path, HookToolKind, ProtectedMatch,
};
use stigmerig_domain::Clock;
use stigmerig_scan::safe_walk::has_sentinel_ancestor;
use stigmerig_store::{append_coupled_audit, open_readonly, run_coupled_tx, AuditAppendSpec, SystemClock};

const MAX_STDIN_BYTES: usize = 65_536;
const SENTINEL_REDACTED: &str = "[REDACTED_SENTINEL_PATH]";

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

struct HookPolicy {
    enforce_test_lock: bool,
    policy_tier: String,
    exclude_globs: Vec<String>,
    extra_globs: Vec<String>,
}

fn infer_policy_tier(cfg: &Value) -> String {
    if let Some(explicit) = cfg
        .get("policy_tier")
        .or_else(|| cfg.get("profile"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        return explicit;
    }
    let has_allowed_teams = cfg
        .get("allowed_teams")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    let has_mcp_rbac = cfg
        .get("mcp")
        .and_then(|m| m.get("audit_rbac"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if has_allowed_teams || has_mcp_rbac {
        "team".to_string()
    } else {
        "solo".to_string()
    }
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
    let policy_tier = infer_policy_tier(&cfg);
    let exclude_globs = string_array(cfg.get("test_lock_exclude_globs"));
    let extra_globs = cfg
        .get("hook_guard")
        .and_then(|hg| string_array_opt(hg.get("protected_globs")))
        .unwrap_or_default();
    HookPolicy {
        enforce_test_lock,
        policy_tier,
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
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if is_reparse_or_symlink(&meta) {
                    return Err(ProtectedMatch {
                        code: "HOOK_SYMLINK_BLOCKED",
                        reason: "symlink or reparse point in target path is blocked",
                        is_sentinel: false,
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(ProtectedMatch {
                    code: "HOOK_SYMLINK_ERROR",
                    reason: "failed to inspect target path metadata",
                    is_sentinel: false,
                });
            }
        }
    }
    Ok(())
}

fn canonicalize_deepest(candidate: &Path) -> Result<(PathBuf, PathBuf), ProtectedMatch> {
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut probe = candidate.to_path_buf();
    loop {
        match std::fs::canonicalize(&probe) {
            Ok(canon) => {
                let mut full = canon.clone();
                for part in suffix.into_iter().rev() {
                    full.push(part);
                }
                return Ok((canon, full));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => match probe.file_name() {
                Some(name) => {
                    suffix.push(name.to_os_string());
                    if !probe.pop() {
                        break;
                    }
                }
                None => break,
            },
            Err(_) => {
                return Err(ProtectedMatch {
                    code: "HOOK_PATH_OUTSIDE_ROOT",
                    reason: "failed to canonicalize target path",
                    is_sentinel: false,
                });
            }
        }
    }
    Err(ProtectedMatch {
        code: "HOOK_PATH_OUTSIDE_ROOT",
        reason: "target path has no resolvable ancestor",
        is_sentinel: false,
    })
}

fn is_within_base(resolved: &str, base: &str) -> bool {
    let r_low = resolved.to_lowercase();
    let b_low = base.trim_end_matches('/').to_lowercase();
    r_low == b_low || r_low.starts_with(&format!("{b_low}/"))
}

fn relative_if_under(resolved: &str, base: &str) -> Option<String> {
    let r_low = resolved.to_lowercase();
    let b_low = base.trim_end_matches('/').to_lowercase();
    if r_low == b_low {
        return Some(String::new());
    }
    let prefix = format!("{b_low}/");
    if r_low.starts_with(&prefix) {
        Some(resolved.get(prefix.len()..).unwrap_or(resolved).to_string())
    } else {
        None
    }
}

fn resolve_and_contain(
    raw_target: &str,
    base_dir: &Path,
) -> Result<(PathBuf, PathBuf, String), ProtectedMatch> {
    let rel = Path::new(raw_target);
    let candidate = if rel.is_absolute() {
        rel.to_path_buf()
    } else {
        base_dir.join(rel)
    };
    check_no_symlink_components(&candidate)?;
    let base_canon_path = std::fs::canonicalize(base_dir).map_err(|_| ProtectedMatch {
        code: "HOOK_PATH_OUTSIDE_ROOT",
        reason: "failed to canonicalize workspace root",
        is_sentinel: false,
    })?;
    let (deepest_canon, resolved_path) = canonicalize_deepest(&candidate)?;
    let base_canon = strip_verbatim(&base_canon_path);
    let resolved = strip_verbatim(&resolved_path);
    if !is_within_base(&resolved, &base_canon) {
        return Err(ProtectedMatch {
            code: "HOOK_PATH_OUTSIDE_ROOT",
            reason: "target escapes workspace root",
            is_sentinel: false,
        });
    }
    let check_path = relative_if_under(&resolved, &base_canon).unwrap_or(resolved);
    Ok((base_canon_path, deepest_canon, check_path))
}

fn check_fs_and_canonical(
    raw_target: &str,
    base_dir: &Path,
    policy: &HookPolicy,
    agent: &str,
    read_only: bool,
) -> Option<ProtectedMatch> {
    let (base_canon_path, deepest_canon, check_path) = match resolve_and_contain(raw_target, base_dir) {
        Ok(vals) => vals,
        Err(blocked) => return Some(blocked),
    };
    if has_sentinel_ancestor(&deepest_canon, Some(&base_canon_path)) {
        return Some(ProtectedMatch {
            code: "HOOK_SENTINEL_DENIED",
            reason: SENTINEL_REDACTED,
            is_sentinel: true,
        });
    }
    if read_only {
        classify_read_path(&check_path)
    } else {
        classify_protected_path(
            &check_path,
            policy.enforce_test_lock,
            agent,
            &policy.exclude_globs,
            &policy.extra_globs,
        )
    }
}

fn record_hook_audit(
    rig_dir: &Path,
    client: &str,
    action: &str,
    status: &str,
    payload_json: &str,
) -> Result<(), String> {
    if !rig_dir.join("queue.db").is_file() || !rig_dir.join("audit.db").is_file() {
        return Ok(());
    }
    let ts = SystemClock.now_utc_iso();
    let actor = format!("hook/{client}");
    run_coupled_tx(rig_dir, |conn| {
        let spec = AuditAppendSpec {
            timestamp: &ts,
            task_id: "HOOK-GUARD",
            action,
            agent: &actor,
            verification_status: status,
            payload_json,
        };
        let _ = append_coupled_audit(conn, &spec)?;
        Ok(Some(()))
    })
    .map_err(|err| err.to_string())
}

fn record_denied_audit(
    rig_dir: &Path,
    client: &str,
    tool_name: &str,
    hit: &ProtectedMatch,
    raw_target: &str,
) -> Result<(), String> {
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
    record_hook_audit(rig_dir, client, "hook_pretool_denied", "denied", &payload_json)
}

fn deny_with_audit(
    rig_dir: &Path,
    client: &str,
    tool_name: &str,
    hit: &ProtectedMatch,
    raw_target: &str,
) -> CliFailure {
    if record_denied_audit(rig_dir, client, tool_name, hit, raw_target).is_err() {
        return deny_response(client, "HOOK_AUDIT_ERROR", "failed to persist hook denial audit row");
    }
    deny_response(client, hit.code, hit.reason)
}

fn deny_response(client: &str, code: &str, reason: &str) -> CliFailure {
    let fix = match code {
        "HOOK_TEST_LOCK" => "Fix: route test edits to unit_tester or adjust test_lock_exclude_globs in rig.json.",
        "HOOK_SENTINEL_PATH" | "HOOK_SENTINEL_DENIED" => {
            "Fix: never access sentinel-protected paths; stay inside task scope."
        }
        "HOOK_RIG_PROTECTED" | "HOOK_CONFIG_PROTECTED" => {
            "Fix: use StigmeRig CLI commands instead of editing control files directly."
        }
        "HOOK_SYMLINK_BLOCKED" | "HOOK_SYMLINK_ERROR" => {
            "Fix: target a regular file path without symlinks or reparse points."
        }
        "HOOK_DESTRUCTIVE_SHELL" => "Fix: avoid destructive recursive rm or force-push commands.",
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

fn extract_trusted_agent() -> String {
    std::env::var("STIGMERIG_AGENT").unwrap_or_default()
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
        .or_else(|| check_fs_and_canonical(target, &base_dir, policy, agent, false));
        if let Some(m) = hit {
            return Err(deny_with_audit(rig_dir, client, tool_name, &m, target));
        }
    }
    let warnings = collect_overlap_warnings(rig_dir, &targets);
    allow_response(client, &warnings)
}

fn evaluate_read_tool(
    rig_dir: &Path,
    client: &str,
    tool_name: &str,
    policy: &HookPolicy,
    payload: &Value,
) -> Result<(), CliFailure> {
    let targets = extract_write_targets(payload);
    let base_dir = resolve_base_dir(rig_dir);
    for target in &targets {
        let hit = classify_read_path(target)
            .or_else(|| check_fs_and_canonical(target, &base_dir, policy, "", true));
        if let Some(m) = hit {
            return Err(deny_with_audit(rig_dir, client, tool_name, &m, target));
        }
    }
    allow_response(client, &[])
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
            return Err(deny_with_audit(rig_dir, client, tool_name, &m, &cmd));
        }
    }
    allow_response(client, &[])
}

fn evaluate_unknown_tool(
    rig_dir: &Path,
    client: &str,
    tool_name: &str,
    policy: &HookPolicy,
) -> Result<(), CliFailure> {
    if policy.policy_tier == "solo" {
        let warn = format!("Unknown hook tool '{tool_name}' allowed under solo profile");
        let payload_json = json!({
            "client": client,
            "tool_name": tool_name,
            "code": "HOOK_UNKNOWN_TOOL_WARN",
        })
        .to_string();
        if record_hook_audit(rig_dir, client, "hook_pretool_unknown_tool", "warn", &payload_json)
            .is_err()
        {
            return Err(deny_response(
                client,
                "HOOK_AUDIT_ERROR",
                "failed to persist unknown-tool audit warning",
            ));
        }
        return allow_response(client, &[warn]);
    }
    let m = ProtectedMatch {
        code: "HOOK_UNKNOWN_TOOL",
        reason: "unknown tool denied under team/enterprise policy",
        is_sentinel: false,
    };
    Err(deny_with_audit(rig_dir, client, tool_name, &m, tool_name))
}

/// Execute `stigmerig hook pre-tool`.
///
/// # Errors
/// Returns [`CliFailure`] with exit code `2` on fail-closed deny decisions.
pub fn run_hook_pre_tool(rig_dir: &Path, args: &HookPreToolArgs) -> Result<(), CliFailure> {
    let client = args.client.as_str();
    let raw_stdin = match read_bounded_stdin() {
        Ok(s) => s,
        Err((code, reason)) => {
            let m = ProtectedMatch { code, reason, is_sentinel: false };
            return Err(deny_with_audit(rig_dir, client, "", &m, "[STDIN_ERROR]"));
        }
    };
    let Ok(payload) = serde_json::from_str::<Value>(&raw_stdin) else {
        let m = ProtectedMatch {
            code: "HOOK_MALFORMED_JSON",
            reason: "hook payload is not valid JSON",
            is_sentinel: false,
        };
        return Err(deny_with_audit(rig_dir, client, "", &m, "[STDIN_ERROR]"));
    };
    if !payload.is_object() {
        let m = ProtectedMatch {
            code: "HOOK_MALFORMED_JSON",
            reason: "hook payload must be a JSON object",
            is_sentinel: false,
        };
        return Err(deny_with_audit(rig_dir, client, "", &m, "[STDIN_ERROR]"));
    }
    let Some(tool_name) = payload
        .get("tool_name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    else {
        let m = ProtectedMatch {
            code: "HOOK_MISSING_TOOL",
            reason: "hook payload missing non-empty string tool_name",
            is_sentinel: false,
        };
        return Err(deny_with_audit(rig_dir, client, "", &m, "[MISSING_TOOL]"));
    };
    let agent = extract_trusted_agent();
    let policy = load_hook_policy(rig_dir);
    match classify_hook_tool_kind(tool_name) {
        HookToolKind::Write => evaluate_write_tool(rig_dir, client, tool_name, &agent, &policy, &payload),
        HookToolKind::Read => evaluate_read_tool(rig_dir, client, tool_name, &policy, &payload),
        HookToolKind::Shell => evaluate_shell_tool(rig_dir, client, tool_name, &agent, &policy, &payload),
        HookToolKind::Unknown => evaluate_unknown_tool(rig_dir, client, tool_name, &policy),
    }
}
