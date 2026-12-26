//! Native CLI library and optional `PyO3` ABI3 extension module for `StigmeRig`.

pub mod args;
pub mod commands;
pub mod format;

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
#[pymodule]
#[allow(clippy::used_underscore_items)]
fn _stigmerig_rust(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(ping, m)?)?;
    m.add_function(wrap_pyfunction!(sqlite_version, m)?)?;
    m.add_function(wrap_pyfunction!(list_tasks_json, m)?)?;
    m.add_function(wrap_pyfunction!(verify_audit_json, m)?)?;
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
}
