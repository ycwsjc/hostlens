use std::path::PathBuf;
use thiserror::Error;

/// Unified error type for `hostlens-engine`.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("core error: {0}")]
    Core(#[from] hostlens_core::CoreError),

    #[error("I/O error accessing {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("security policy denied action: {0}")]
    PolicyDenied(String),

    #[error("FIM watcher error: {0}")]
    Watcher(String),

    #[error("operation requires Linux host environment: {0}")]
    UnsupportedPlatform(String),

    #[error("command execution error: {0}")]
    CommandFailed(String),
}

pub type EngineResult<T> = Result<T, EngineError>;
