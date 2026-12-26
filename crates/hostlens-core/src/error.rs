use std::path::PathBuf;
use thiserror::Error;

/// Unified error type for `hostlens-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error accessing {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse YAML from {path}: {source}")]
    YamlParse {
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },

    #[error("invalid regex in rule '{rule_id}' (pattern: `{pattern}`): {source}")]
    InvalidRegex {
        rule_id: String,
        pattern: String,
        #[source]
        source: regex::Error,
    },

    #[error("configuration validation error: {0}")]
    Validation(String),
}
