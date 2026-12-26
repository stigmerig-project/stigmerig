//! Output formatting and stdout-locked writer helpers (zero `print_stdout` warnings).

use serde::Serialize;
use serde_json::json;
use std::io::Write;
use stigmerig_domain::{TaskRecord, TaskSummary};

/// Write a line to locked stdout and flush immediately.
///
/// # Errors
/// Returns `std::io::Error` if writing or flushing fails.
pub fn write_stdout_line(text: &str) -> std::io::Result<()> {
    let stdout = std::io::stdout();
    let mut handle = stdout.lock();
    handle.write_all(text.as_bytes())?;
    handle.write_all(b"\n")?;
    handle.flush()
}

/// Write a line to locked stderr.
pub fn write_stderr_line(text: &str) {
    let stderr = std::io::stderr();
    let mut handle = stderr.lock();
    let _ = handle.write_all(text.as_bytes());
    let _ = handle.write_all(b"\n");
    let _ = handle.flush();
}

/// Serialize a value to JSON (pretty or compact).
///
/// # Errors
/// Returns `serde_json::Error` if encoding fails.
pub fn encode_json<T: Serialize>(value: &T, compact: bool) -> Result<String, serde_json::Error> {
    if compact {
        serde_json::to_string(value)
    } else {
        serde_json::to_string_pretty(value)
    }
}

/// Format plain compact task list matching Python `stigmerig task list`.
#[must_use]
pub fn format_compact_task_list(tasks: &[TaskRecord]) -> String {
    if tasks.is_empty() {
        return "[]".to_string();
    }
    let mut out = String::from("[\n");
    for (idx, task) in tasks.iter().enumerate() {
        let summary = TaskSummary::from(task);
        let row = serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_string());
        out.push_str("  ");
        out.push_str(&row);
        if idx + 1 < tasks.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push(']');
    out
}

/// Emit optional `STIGMERIG_TIMING=1` phase timer JSON on stderr.
pub fn maybe_emit_timing(
    enabled: bool,
    startup_parse_ms: f64,
    sqlite_open_query_ms: f64,
    json_serialize_ms: f64,
    internal_total_ms: f64,
) {
    if !enabled {
        return;
    }
    let payload = json!({
        "startup_parse_ms": (startup_parse_ms * 1000.0).round() / 1000.0,
        "sqlite_open_query_ms": (sqlite_open_query_ms * 1000.0).round() / 1000.0,
        "json_serialize_ms": (json_serialize_ms * 1000.0).round() / 1000.0,
        "internal_total_ms": (internal_total_ms * 1000.0).round() / 1000.0,
    });
    write_stderr_line(&payload.to_string());
}
