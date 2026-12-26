use regex::Regex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use tracing::{info, warn};

use crate::error::CoreError;
use crate::models::{now_iso, RuleCategory, RuleEntry, RuleSet, Severity};

/// Embedded fallback copy of `rules/builtin_rules.yaml` on Linux for zero-dependency single-binary operation.
#[cfg(target_os = "linux")]
pub const BUILTIN_RULES_YAML: &str = include_str!("../../../rules/builtin_rules.yaml");

/// Load the built-in `rules/builtin_rules.yaml` content (embedded on Linux, read from repository path on non-Linux hosts).
pub fn builtin_rules_yaml() -> Result<Cow<'static, str>, CoreError> {
    #[cfg(target_os = "linux")]
    {
        Ok(Cow::Borrowed(BUILTIN_RULES_YAML))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let candidates = [
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/builtin_rules.yaml"),
            PathBuf::from("rules/builtin_rules.yaml"),
        ];
        for candidate in &candidates {
            if candidate.exists() {
                let text = fs::read_to_string(candidate).map_err(|source| CoreError::Io {
                    path: candidate.clone(),
                    source,
                })?;
                return Ok(Cow::Owned(text));
            }
        }
        Err(CoreError::Io {
            path: candidates[0].clone(),
            source: std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "builtin_rules.yaml not found",
            ),
        })
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    entry: RuleEntry,
    regex: Regex,
}

/// Generic signature match produced by `RuleEngine`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleMatch {
    pub rule_id: String,
    pub rule_name: String,
    pub category: RuleCategory,
    pub severity: Severity,
    pub description: String,
    pub matched_text: String,
}

/// Structured SSH authentication failure match extracted via named regex captures.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SshFailureMatch {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub ip: String,
    pub user: String,
}

/// Serializable summary returned by `GET /api/rules`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleEngineInfo {
    pub source_path: String,
    pub version: String,
    pub name: String,
    pub description: String,
    pub updated_at: String,
    pub loaded_at: String,
    pub total_rules: usize,
    pub enabled_rules: usize,
    pub rules: Vec<RuleEntry>,
    pub high_risk_temp_dirs: Vec<String>,
    pub interactive_shells: Vec<String>,
    pub default_fim_paths: Vec<String>,
}

/// Hot-reloadable YAML rule engine with pre-compiled regular expressions.
#[derive(Debug, Clone)]
pub struct RuleEngine {
    source_path: Option<PathBuf>,
    last_modified: Option<SystemTime>,
    loaded_at: String,
    ruleset: RuleSet,
    ssh_failure: Vec<CompiledRule>,
    reverse_shell: Vec<CompiledRule>,
    cron_persistence: Vec<CompiledRule>,
    suspicious_ssh_key: Vec<CompiledRule>,
    malicious_process: Vec<CompiledRule>,
    sudoers_danger: Vec<CompiledRule>,
}

impl RuleEngine {
    /// Load the built-in `rules/builtin_rules.yaml` ruleset.
    pub fn from_builtin() -> Result<Self, CoreError> {
        let yaml = builtin_rules_yaml()?;
        Self::from_yaml_str(&yaml)
    }

    /// Parse and compile a ruleset from an inline YAML string.
    pub fn from_yaml_str(yaml: &str) -> Result<Self, CoreError> {
        let ruleset: RuleSet =
            serde_yaml::from_str(yaml).map_err(|source| CoreError::YamlParse {
                path: "<inline>".into(),
                source,
            })?;
        Self::compile(ruleset, None, None)
    }

    /// Load and compile a ruleset from a YAML file on disk.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path_ref = path.as_ref();
        let content = fs::read_to_string(path_ref).map_err(|source| CoreError::Io {
            path: path_ref.to_path_buf(),
            source,
        })?;
        let modified = fs::metadata(path_ref).and_then(|m| m.modified()).ok();
        let ruleset: RuleSet =
            serde_yaml::from_str(&content).map_err(|source| CoreError::YamlParse {
                path: path_ref.to_path_buf(),
                source,
            })?;
        Self::compile(ruleset, Some(path_ref.to_path_buf()), modified)
    }

    /// Load from disk if `path` exists; otherwise fall back to the embedded built-in ruleset.
    pub fn load_or_builtin(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path_ref = path.as_ref();
        if path_ref.exists() {
            Self::load_from_file(path_ref)
        } else {
            warn!(
                path = %path_ref.display(),
                "rules file not found on disk; falling back to embedded builtin rules"
            );
            let mut engine = Self::from_builtin()?;
            engine.source_path = Some(path_ref.to_path_buf());
            Ok(engine)
        }
    }

    /// Hot-reload rules if the backing YAML file's modification time changed.
    ///
    /// Returns `Ok(true)` if rules were reloaded, `Ok(false)` if unchanged or running
    /// purely in-memory without a backing file on disk. On parse/regex failure, the
    /// previous compiled ruleset remains intact.
    pub fn reload_if_changed(&mut self) -> Result<bool, CoreError> {
        let Some(path) = self.source_path.clone() else {
            return Ok(false);
        };
        if !path.exists() {
            return Ok(false);
        }

        let current_mtime = fs::metadata(&path)
            .and_then(|m| m.modified())
            .map_err(|source| CoreError::Io {
                path: path.clone(),
                source,
            })?;

        let changed = match self.last_modified {
            Some(prev) => current_mtime != prev,
            None => true,
        };
        if !changed {
            return Ok(false);
        }

        let refreshed = Self::load_from_file(&path)?;
        info!(
            path = %path.display(),
            version = %refreshed.ruleset.version,
            rules = refreshed.ruleset.all_rules().len(),
            "hot-reloaded HostLens YAML ruleset"
        );
        *self = refreshed;
        Ok(true)
    }

    /// Unconditionally reload from disk if a backing file exists, or recompile built-in rules.
    pub fn force_reload(&mut self) -> Result<bool, CoreError> {
        if let Some(path) = self.source_path.clone() {
            if path.exists() {
                let refreshed = Self::load_from_file(&path)?;
                *self = refreshed;
                return Ok(true);
            }
        }
        let mut refreshed = Self::from_builtin()?;
        refreshed.source_path = self.source_path.clone();
        *self = refreshed;
        Ok(true)
    }

    fn compile(
        ruleset: RuleSet,
        source_path: Option<PathBuf>,
        last_modified: Option<SystemTime>,
    ) -> Result<Self, CoreError> {
        let ssh_failure = compile_group(&ruleset.ssh_failure_patterns)?;
        let reverse_shell = compile_group(&ruleset.reverse_shell_patterns)?;
        let cron_persistence = compile_group(&ruleset.cron_persistence_patterns)?;
        let suspicious_ssh_key = compile_group(&ruleset.suspicious_ssh_key_patterns)?;
        let malicious_process = compile_group(&ruleset.malicious_process_patterns)?;
        let sudoers_danger = compile_group(&ruleset.sudoers_danger_patterns)?;

        Ok(Self {
            source_path,
            last_modified,
            loaded_at: now_iso(),
            ruleset,
            ssh_failure,
            reverse_shell,
            cron_persistence,
            suspicious_ssh_key,
            malicious_process,
            sudoers_danger,
        })
    }

    /// Match a log line from `/var/log/secure` or `/var/log/auth.log` for SSH authentication failures.
    pub fn match_ssh_failure(&self, line: &str) -> Option<SshFailureMatch> {
        for rule in &self.ssh_failure {
            if let Some(caps) = rule.regex.captures(line) {
                let ip = caps
                    .name("ip")
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();
                if ip.is_empty() {
                    continue;
                }
                let user = caps
                    .name("user")
                    .map(|m| m.as_str().to_string())
                    .filter(|u| !u.is_empty())
                    .unwrap_or_else(|| "unknown".to_string());
                return Some(SshFailureMatch {
                    rule_id: rule.entry.id.clone(),
                    rule_name: rule.entry.name.clone(),
                    severity: rule.entry.severity,
                    ip,
                    user,
                });
            }
        }
        None
    }

    /// Match a process command line against reverse shell signatures.
    pub fn match_reverse_shell(&self, cmdline: &str) -> Vec<RuleMatch> {
        match_group(&self.reverse_shell, cmdline)
    }

    /// Match a non-comment cron entry line against persistence signatures.
    pub fn match_cron_line(&self, line: &str) -> Vec<RuleMatch> {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Vec::new();
        }
        match_group(&self.cron_persistence, trimmed)
    }

    /// Match a line from `authorized_keys` against suspicious SSH key patterns.
    pub fn match_ssh_key(&self, line: &str) -> Vec<RuleMatch> {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Vec::new();
        }
        match_group(&self.suspicious_ssh_key, trimmed)
    }

    /// Match a process command line against malicious/masqueraded process patterns.
    pub fn match_malicious_process(&self, cmdline: &str) -> Vec<RuleMatch> {
        match_group(&self.malicious_process, cmdline)
    }

    /// Match a line from `/etc/sudoers.d/*` against high-risk privilege escalation patterns.
    pub fn match_sudoers_line(&self, line: &str) -> Vec<RuleMatch> {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Vec::new();
        }
        match_group(&self.sudoers_danger, trimmed)
    }

    /// Check whether an executable path starts with one of the configured high-risk temp directories.
    pub fn is_high_risk_temp_path(&self, path: &str) -> bool {
        self.ruleset
            .high_risk_temp_dirs
            .iter()
            .any(|dir| path.starts_with(dir.as_str()))
    }

    /// Check whether a process `comm` matches a configured interactive shell/interpreter name.
    pub fn is_interactive_shell(&self, comm: &str) -> bool {
        self.ruleset
            .interactive_shells
            .iter()
            .any(|shell| shell.eq_ignore_ascii_case(comm))
    }

    pub fn default_fim_paths(&self) -> &[String] {
        &self.ruleset.default_fim_paths
    }

    pub fn high_risk_temp_dirs(&self) -> &[String] {
        &self.ruleset.high_risk_temp_dirs
    }

    pub fn ruleset(&self) -> &RuleSet {
        &self.ruleset
    }

    pub fn loaded_at(&self) -> &str {
        &self.loaded_at
    }

    /// Export metadata and flattened rule inventory for `GET /api/rules`.
    pub fn metadata(&self) -> RuleEngineInfo {
        let rules: Vec<RuleEntry> = self.ruleset.all_rules().into_iter().cloned().collect();
        let total_rules = rules.len();
        let enabled_rules = rules.iter().filter(|r| r.enabled).count();
        let source_path = self
            .source_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<embedded:builtin_rules.yaml>".to_string());

        RuleEngineInfo {
            source_path,
            version: self.ruleset.version.clone(),
            name: self.ruleset.name.clone(),
            description: self.ruleset.description.clone(),
            updated_at: self.ruleset.updated_at.clone(),
            loaded_at: self.loaded_at.clone(),
            total_rules,
            enabled_rules,
            rules,
            high_risk_temp_dirs: self.ruleset.high_risk_temp_dirs.clone(),
            interactive_shells: self.ruleset.interactive_shells.clone(),
            default_fim_paths: self.ruleset.default_fim_paths.clone(),
        }
    }
}

fn compile_group(entries: &[RuleEntry]) -> Result<Vec<CompiledRule>, CoreError> {
    let mut compiled = Vec::with_capacity(entries.len());
    for entry in entries {
        if !entry.enabled {
            continue;
        }
        let regex = Regex::new(&entry.pattern).map_err(|source| CoreError::InvalidRegex {
            rule_id: entry.id.clone(),
            pattern: entry.pattern.clone(),
            source,
        })?;
        compiled.push(CompiledRule {
            entry: entry.clone(),
            regex,
        });
    }
    Ok(compiled)
}

fn match_group(rules: &[CompiledRule], haystack: &str) -> Vec<RuleMatch> {
    let mut hits = Vec::new();
    for rule in rules {
        if let Some(m) = rule.regex.find(haystack) {
            hits.push(RuleMatch {
                rule_id: rule.entry.id.clone(),
                rule_name: rule.entry.name.clone(),
                category: rule.entry.category,
                severity: rule.entry.severity,
                description: rule.entry.description.clone(),
                matched_text: m.as_str().to_string(),
            });
        }
    }
    hits
}
