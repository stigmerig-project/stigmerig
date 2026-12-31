//! Native CLI library and optional `PyO3` ABI3 extension module for `StigmeRig`.

pub mod args;
pub mod commands;
pub mod format;
pub mod hook;

#[cfg(feature = "python")]
use pyo3::prelude::*;

/// Return a static liveness response.
#[must_use]
pub fn ping_native() -> &'static str {
    "pong"
}

/// Return the bundled `SQLite` version from `stigmerig-store`.
#[must_use]
pub fn sqlite_version_native() -> String {
    stigmerig_store::sqlite_version()
}

/// Return active tasks as a JSON array string.
///
/// # Errors
/// Returns an error message on store or serialization failure.
pub fn list_tasks_json_native(rig_dir: &str) -> Result<String, String> {
    let filter = stigmerig_store::ListTasksFilter {
        active_only: true,
        ..stigmerig_store::ListTasksFilter::default()
    };
    let tasks = stigmerig_store::list_tasks(std::path::Path::new(rig_dir), &filter)
        .map_err(|e| e.to_string())?;
    serde_json::to_string(&tasks).map_err(|e| e.to_string())
}

/// Verify the audit chain and return JSON result string.
///
/// # Errors
/// Returns an error message on store or serialization failure.
pub fn verify_audit_json_native(rig_dir: &str) -> Result<String, String> {
    let res = stigmerig_store::verify_audit_chain(std::path::Path::new(rig_dir))
        .map_err(|e| e.to_string())?;
    serde_json::to_string(&res).map_err(|e| e.to_string())
}

/// Sign canonical receipt payload fields using `STIGMERIG_RECEIPT_KEY_B64` read directly in Rust.
///
/// # Errors
/// Returns an error message if the key env var is missing/malformed or payload validation fails.
pub fn sign_receipt_json_native(fields_json: &str) -> Result<String, String> {
    stigmerig_domain::sign_receipt_json(fields_json).map_err(|e| e.to_string())
}

/// Verify a detached Ed25519 receipt JSON envelope against a trusted public-key map JSON.
///
/// # Errors
/// Returns an error message only on serialization failure.
pub fn verify_receipt_json_native(receipt_json: &str, trusted_keys_json: &str) -> Result<String, String> {
    stigmerig_domain::verify_receipt_json(receipt_json, trusted_keys_json).map_err(|e| e.to_string())
}

#[cfg(feature = "python")]
#[pyfunction]
fn ping() -> &'static str {
    ping_native()
}

#[cfg(feature = "python")]
#[pyfunction]
fn sqlite_version() -> String {
    sqlite_version_native()
}

#[cfg(feature = "python")]
#[pyfunction]
fn list_tasks_json(rig_dir: &str) -> PyResult<String> {
    list_tasks_json_native(rig_dir).map_err(pyo3::exceptions::PyRuntimeError::new_err)
}

#[cfg(feature = "python")]
#[pyfunction]
fn verify_audit_json(rig_dir: &str) -> PyResult<String> {
    verify_audit_json_native(rig_dir).map_err(pyo3::exceptions::PyRuntimeError::new_err)
}

#[cfg(feature = "python")]
#[pyfunction]
fn sign_receipt_json(fields_json: &str) -> PyResult<String> {
    sign_receipt_json_native(fields_json).map_err(pyo3::exceptions::PyRuntimeError::new_err)
}

#[cfg(feature = "python")]
#[pyfunction]
fn verify_receipt_json(receipt_json: &str, trusted_keys_json: &str) -> PyResult<String> {
    verify_receipt_json_native(receipt_json, trusted_keys_json)
        .map_err(pyo3::exceptions::PyRuntimeError::new_err)
}

#[cfg(feature = "python")]
#[pymodule]
#[allow(clippy::used_underscore_items)]
fn _stigmerig_rust(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(ping, m)?)?;
    m.add_function(wrap_pyfunction!(sqlite_version, m)?)?;
    m.add_function(wrap_pyfunction!(list_tasks_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_audit_json, m)?)?;
    m.add_function(wrap_pyfunction!(sign_receipt_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_receipt_json, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_exports_work() {
        assert_eq!(ping_native(), "pong");
        let ver = sqlite_version_native();
        let parts: Vec<u32> = ver.split('.').filter_map(|p| p.parse().ok()).collect();
        assert!(parts.as_slice() >= [3, 50, 2].as_slice());
    }

    #[test]
    fn receipt_verify_export_checks_golden_and_untrusted() -> Result<(), Box<dyn std::error::Error>> {
        let receipt = r#"{"schema_version":1,"key_id":"21fe31dfa154a261","public_key_b64":"11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=","signature":"/rZ5Rz1Akr06M+fdzPbHhhN1dWrGGdIY9KDWTwi/ps+oqkcZ3GNLhyDUi9ux52tkqwyZDmHRWpXWdV3RWuFLDA==","payload":{"action":"task_approved","entry_hash":"6cc02d1948cd622cf62353abc4c54c18c354451b846f89b02b0eafe5d8b33acc","entry_id":1,"merkle_root":"0000000000000000000000000000000000000000000000000000000000000000","rig_path":"src/stigmerig/safe.py","task_id":"TSK-GOLD-001","timestamp":"2026-01-01T00:00:00Z"}}"#;
        let trusted = r#"{"21fe31dfa154a261":"11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="}"#;
        let ok: serde_json::Value = serde_json::from_str(&verify_receipt_json_native(receipt, trusted)?)?;
        assert_eq!(ok.get("ok").and_then(serde_json::Value::as_bool), Some(true));
        let bad: serde_json::Value = serde_json::from_str(&verify_receipt_json_native(receipt, "{}")?)?;
        assert_eq!(bad.get("code").and_then(serde_json::Value::as_str), Some("RECEIPT_UNTRUSTED_KEY"));
        Ok(())
    }
}
