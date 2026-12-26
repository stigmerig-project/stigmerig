//! Parallel native scan engine for `StigmeRig` (zero `stigmerig-store` dependency).

pub mod blob_cache;
pub mod clones;
pub mod gate;
pub mod health;
pub mod leaks;
pub mod lexer;
pub mod safe_walk;
pub mod topology;
pub mod traps;

use thiserror::Error;

/// Typed errors returned by `stigmerig-scan` engines.
#[derive(Debug, Error)]
pub enum ScanError {
    /// One or more active trap patterns require backtracking unsupported by Thompson DFA.
    #[error("non-linear trap patterns require Python fallback")]
    NonlinearPattern { nonlinear_trap_ids: Vec<String> },

    /// Native `.py` AST health parity is unverified; caller should fall back to Python.
    #[error("python AST parity unverified; fall back to Python engine")]
    PyAstParityUnverified,

    /// Filesystem or process I/O error with sentinel-redacted path context.
    #[error("scan I/O error: {0}")]
    Io(String),

    /// Input path violated traversal, NUL, drive-prefix, symlink, or airgap rules.
    #[error("unsafe path rejected: {0}")]
    UnsafePath(String),

    /// Trap or config JSON payload could not be parsed.
    #[error("invalid scan configuration: {0}")]
    Config(String),
}

impl ScanError {
    /// Return the stable JSON error code for fallback-capable errors, if any.
    #[must_use]
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::NonlinearPattern { .. } => Some("TRAP_NONLINEAR_PATTERN"),
            Self::PyAstParityUnverified => Some("PY_AST_PARITY_UNVERIFIED"),
            Self::Io(_) | Self::UnsafePath(_) | Self::Config(_) => None,
        }
    }
}
