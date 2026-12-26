use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use crate::error::CoreError;
use crate::models::{default_node_id, WebhookTarget};

/// Dynamic alert thresholds for system resources and SSH brute-force detection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ThresholdConfig {
    pub cpu_warn: f64,
    pub cpu_crit: f64,
    pub mem_warn: f64,
    pub mem_crit: f64,
    pub disk_warn: f64,
    pub disk_crit: f64,
    pub ssh_fail_threshold: u32,
}

impl Default for ThresholdConfig {
    fn default() -> Self {
        Self {
            cpu_warn: 75.0,
            cpu_crit: 90.0,
            mem_warn: 80.0,
            mem_crit: 92.0,
            disk_warn: 80.0,
            disk_crit: 92.0,
            ssh_fail_threshold: 5,
        }
    }
}

impl ThresholdConfig {
    /// Validate that every warning threshold is strictly below its critical threshold
    /// and within valid percentage bounds.
    pub fn validate(&self) -> Result<(), CoreError> {
        let pairs = [
            ("cpu", self.cpu_warn, self.cpu_crit),
            ("mem", self.mem_warn, self.mem_crit),
            ("disk", self.disk_warn, self.disk_crit),
        ];

        for (name, warn, crit) in pairs {
            if !warn.is_finite() || !crit.is_finite() {
                return Err(CoreError::Validation(format!(
                    "{name} threshold values must be finite numbers"
                )));
            }
            if !(1.0..=100.0).contains(&warn) || !(1.0..=100.0).contains(&crit) {
                return Err(CoreError::Validation(format!(
                    "{name} thresholds must be within 1..=100"
                )));
            }
            if warn >= crit {
                return Err(CoreError::Validation(format!(
                    "{name}_warn ({warn}) must be strictly less than {name}_crit ({crit})"
                )));
            }
        }

        if self.ssh_fail_threshold == 0 {
            return Err(CoreError::Validation(
                "ssh_fail_threshold must be at least 1".to_string(),
            ));
        }

        Ok(())
    }
}

fn default_probe_timeout_ms() -> u64 {
    2000
}

/// Optional HTTP endpoint health probe target configured by the operator.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MonitoredEndpointConfig {
    pub name: String,
    pub url: String,
    #[serde(default = "default_probe_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_bind_addr() -> String {
    "127.0.0.1:28090".to_string()
}

fn default_data_dir() -> String {
    "/var/lib/hostlens".to_string()
}

fn default_sandbox_dir() -> String {
    "/var/lib/hostlens/sandbox".to_string()
}

fn default_metrics_interval() -> u64 {
    5
}

fn default_security_interval() -> u64 {
    300
}

fn default_retention_hours() -> u64 {
    24
}

fn default_rules_path() -> String {
    "rules/builtin_rules.yaml".to_string()
}

fn default_true() -> bool {
    true
}

fn default_monitored_services() -> Vec<String> {
    vec![
        "sshd".to_string(),
        "firewalld".to_string(),
        "crond".to_string(),
        "rsyslog".to_string(),
    ]
}

fn default_protected_ips() -> Vec<String> {
    vec!["127.0.0.1".to_string(), "::1".to_string()]
}

fn default_protected_users() -> Vec<String> {
    vec!["root".to_string()]
}

fn default_fim_paths() -> Vec<String> {
    vec![
        "/etc/passwd".to_string(),
        "/etc/shadow".to_string(),
        "/etc/group".to_string(),
        "/etc/sudoers".to_string(),
        "/etc/ssh/sshd_config".to_string(),
        "/etc/crontab".to_string(),
    ]
}

/// Top-level YAML configuration for HostLens v2.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct HostLensConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    #[serde(default = "default_node_id")]
    pub node_id: String,
    #[serde(default)]
    pub api_token: Option<String>,
    /// Allow Webhook delivery to private, loopback, link-local, or cloud metadata IPs.
    /// Defaults to `false` (strict SSRF protection).
    #[serde(default)]
    pub allow_private_webhooks: bool,
    /// Enable sandbox attack simulation and stress drill HTTP endpoints (`/api/demo/*`).
    /// Defaults to `false` for production safety.
    #[serde(default)]
    pub enable_demo_endpoints: bool,
    /// Trust `X-Forwarded-For` proxy headers when resolving client IP for rate limiting & audit logs.
    /// Defaults to `false` (use real TCP peer `ConnectInfo` address only).
    #[serde(default)]
    pub trust_proxy_headers: bool,
    #[serde(default = "default_data_dir")]
    pub data_dir: String,
    #[serde(default = "default_sandbox_dir")]
    pub sandbox_dir: String,
    #[serde(default = "default_metrics_interval")]
    pub metrics_interval_sec: u64,
    #[serde(default = "default_security_interval")]
    pub security_scan_interval_sec: u64,
    #[serde(default = "default_retention_hours")]
    pub metrics_retention_hours: u64,
    #[serde(default = "default_rules_path")]
    pub rules_path: String,
    #[serde(default = "default_true")]
    pub enable_inotify_fim: bool,
    #[serde(default)]
    pub monitored_endpoints: Vec<MonitoredEndpointConfig>,
    #[serde(default = "default_monitored_services")]
    pub monitored_services: Vec<String>,
    #[serde(default = "default_protected_ips")]
    pub protected_ips: Vec<String>,
    #[serde(default = "default_protected_users")]
    pub protected_users: Vec<String>,
    #[serde(default = "default_fim_paths")]
    pub fim_paths: Vec<String>,
    #[serde(default)]
    pub thresholds: ThresholdConfig,
    #[serde(default)]
    pub webhooks: Vec<WebhookTarget>,
}

impl Default for HostLensConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            node_id: default_node_id(),
            api_token: None,
            allow_private_webhooks: false,
            enable_demo_endpoints: false,
            trust_proxy_headers: false,
            data_dir: default_data_dir(),
            sandbox_dir: default_sandbox_dir(),
            metrics_interval_sec: default_metrics_interval(),
            security_scan_interval_sec: default_security_interval(),
            metrics_retention_hours: default_retention_hours(),
            rules_path: default_rules_path(),
            enable_inotify_fim: true,
            monitored_endpoints: Vec::new(),
            monitored_services: default_monitored_services(),
            protected_ips: default_protected_ips(),
            protected_users: default_protected_users(),
            fim_paths: default_fim_paths(),
            thresholds: ThresholdConfig::default(),
            webhooks: Vec::new(),
        }
    }
}

impl HostLensConfig {
    /// Parse and validate configuration from a YAML string.
    pub fn from_yaml_str(yaml: &str) -> Result<Self, CoreError> {
        let cfg: Self = serde_yaml::from_str(yaml).map_err(|source| CoreError::YamlParse {
            path: "<inline>".into(),
            source,
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load and validate configuration from a YAML file on disk.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path_ref = path.as_ref();
        let content = fs::read_to_string(path_ref).map_err(|source| CoreError::Io {
            path: path_ref.to_path_buf(),
            source,
        })?;
        let cfg: Self = serde_yaml::from_str(&content).map_err(|source| CoreError::YamlParse {
            path: path_ref.to_path_buf(),
            source,
        })?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load configuration if `path` is provided and exists, otherwise return defaults.
    pub fn load_or_default(path: Option<&Path>) -> Result<Self, CoreError> {
        match path {
            Some(p) if p.exists() => Self::load_from_file(p),
            _ => Ok(Self::default()),
        }
    }

    /// Return the configured API token only when it is non-empty after trimming.
    pub fn effective_api_token(&self) -> Option<&str> {
        self.api_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// Validate invariants across config fields.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.bind_addr.trim().is_empty() {
            return Err(CoreError::Validation(
                "bind_addr must not be empty".to_string(),
            ));
        }
        if self.node_id.trim().is_empty() {
            return Err(CoreError::Validation(
                "node_id must not be empty".to_string(),
            ));
        }
        if self.metrics_interval_sec == 0 {
            return Err(CoreError::Validation(
                "metrics_interval_sec must be at least 1".to_string(),
            ));
        }
        if self.security_scan_interval_sec == 0 {
            return Err(CoreError::Validation(
                "security_scan_interval_sec must be at least 1".to_string(),
            ));
        }
        if self.metrics_retention_hours == 0 {
            return Err(CoreError::Validation(
                "metrics_retention_hours must be at least 1".to_string(),
            ));
        }
        for ep in &self.monitored_endpoints {
            if ep.name.trim().is_empty() || ep.url.trim().is_empty() {
                return Err(CoreError::Validation(
                    "monitored_endpoints entries must have non-empty name and url".to_string(),
                ));
            }
        }
        for wh in &self.webhooks {
            if wh.id.trim().is_empty() || wh.url.trim().is_empty() {
                return Err(CoreError::Validation(
                    "webhook targets must have non-empty id and url".to_string(),
                ));
            }
        }
        self.thresholds.validate()?;
        Ok(())
    }
}
