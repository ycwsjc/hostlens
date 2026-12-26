use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

use crate::config::ThresholdConfig;

pub fn default_node_id() -> String {
    "local".to_string()
}

pub fn now_unix() -> i64 {
    Utc::now().timestamp()
}

pub fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Alert / finding severity ordered from lowest (`Info`) to highest (`Critical`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    #[default]
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Detector execution status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DetectorStatus {
    Ok,
    Warning,
    Critical,
}

/// Operating mode of a HostLens instance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeMode {
    #[default]
    Hub,
    Agent,
    Standalone,
}

/// Online status of a monitored node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeStatus {
    #[default]
    Online,
    Degraded,
    Offline,
}

/// Summary card for a single managed node (local or remote Agent).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NodeSummary {
    #[serde(default = "default_node_id")]
    pub node_id: String,
    pub hostname: String,
    pub ip: String,
    pub os: String,
    pub kernel: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub agent_version: String,
    #[serde(default)]
    pub mode: NodeMode,
    #[serde(default)]
    pub status: NodeStatus,
    pub last_seen: i64,
    pub last_seen_at: String,
    pub score: u32,
    pub active_threats: usize,
    #[serde(default)]
    pub rss_kb: u64,
    #[serde(default)]
    pub fim_watcher_active: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct HostInfo {
    pub hostname: String,
    pub ip: String,
    pub os: String,
    pub kernel: String,
    #[serde(default)]
    pub arch: String,
    pub uptime_sec: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CpuMetrics {
    pub usage_pct: f64,
    pub user_pct: f64,
    pub sys_pct: f64,
    pub iowait_pct: f64,
    pub cores: usize,
    pub model: String,
    pub load_1m: f64,
    pub load_5m: f64,
    pub load_15m: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct MemoryMetrics {
    pub total_mb: u64,
    pub used_mb: u64,
    pub avail_mb: u64,
    pub used_pct: f64,
    pub swap_total_mb: u64,
    pub swap_used_mb: u64,
    pub swap_pct: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PartitionInfo {
    pub device: String,
    pub mount: String,
    #[serde(default)]
    pub fs_type: String,
    pub total_gb: f64,
    pub used_gb: f64,
    pub avail_gb: f64,
    pub used_pct: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DiskMetrics {
    pub root_total_gb: f64,
    pub root_used_gb: f64,
    pub root_avail_gb: f64,
    pub root_used_pct: f64,
    pub read_kbs: f64,
    pub write_kbs: f64,
    #[serde(default)]
    pub partitions: Vec<PartitionInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct NetworkMetrics {
    pub rx_kbs: f64,
    pub tx_kbs: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ProcessSummary {
    pub total: usize,
    pub running: usize,
    pub sleeping: usize,
    pub stopped: usize,
    pub zombie: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TopProcess {
    pub pid: u32,
    pub user: String,
    pub cpu_pct: f64,
    pub mem_pct: f64,
    #[serde(default)]
    pub rss_kb: u64,
    pub comm: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ListeningPort {
    pub proto: String,
    pub local_addr: String,
    pub port: u16,
    pub process: String,
    pub pid: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServiceStatus {
    pub name: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EndpointProbe {
    pub name: String,
    pub url: String,
    pub http_code: u16,
    pub latency_ms: u64,
    pub healthy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ThresholdAlert {
    pub metric: String,
    pub severity: String,
    pub message: String,
}

/// Complete real-time telemetry snapshot collected without external subprocesses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MetricSnapshot {
    #[serde(default = "default_node_id")]
    pub node_id: String,
    pub collected_at: String,
    pub timestamp: i64,
    pub duration_ms: u64,
    #[serde(default = "default_metrics_engine")]
    pub engine: String,
    #[serde(default)]
    pub collector_rss_kb: u64,
    #[serde(default)]
    pub fim_watcher_active: bool,
    pub host: HostInfo,
    pub cpu: CpuMetrics,
    pub memory: MemoryMetrics,
    pub disk: DiskMetrics,
    pub network: NetworkMetrics,
    pub processes: ProcessSummary,
    #[serde(default)]
    pub services: Vec<ServiceStatus>,
    #[serde(default)]
    pub hosted_endpoints: Vec<EndpointProbe>,
    #[serde(default)]
    pub top_processes: Vec<TopProcess>,
    #[serde(default)]
    pub top_mem_processes: Vec<TopProcess>,
    #[serde(default)]
    pub listening_ports: Vec<ListeningPort>,
    #[serde(default)]
    pub threshold_alerts: Vec<ThresholdAlert>,
}

fn default_metrics_engine() -> String {
    "hostlens-rs/procfs".to_string()
}

impl MetricSnapshot {
    /// Convert this snapshot into a compact time-series point for SQLite storage.
    pub fn to_history_point(&self) -> MetricHistoryPoint {
        MetricHistoryPoint {
            ts: self.timestamp,
            collected_at: self.collected_at.clone(),
            cpu_pct: self.cpu.usage_pct,
            cpu_user: self.cpu.user_pct,
            cpu_sys: self.cpu.sys_pct,
            load_1m: self.cpu.load_1m,
            load_5m: self.cpu.load_5m,
            load_15m: self.cpu.load_15m,
            mem_pct: self.memory.used_pct,
            mem_used_mb: self.memory.used_mb,
            mem_total_mb: self.memory.total_mb,
            disk_pct: self.disk.root_used_pct,
            disk_read_kbs: self.disk.read_kbs,
            disk_write_kbs: self.disk.write_kbs,
            net_rx_kbs: self.network.rx_kbs,
            net_tx_kbs: self.network.tx_kbs,
        }
    }

    /// Evaluate configured warning/critical thresholds against CPU, memory, and root disk.
    pub fn evaluate_thresholds(&self, thresholds: &ThresholdConfig) -> Vec<ThresholdAlert> {
        let mut alerts = Vec::new();

        if self.cpu.usage_pct >= thresholds.cpu_crit {
            alerts.push(ThresholdAlert {
                metric: "cpu".to_string(),
                severity: "critical".to_string(),
                message: format!(
                    "CPU 使用率 {:.1}% 达到严重告警阈值 ({:.0}%)",
                    self.cpu.usage_pct, thresholds.cpu_crit
                ),
            });
        } else if self.cpu.usage_pct >= thresholds.cpu_warn {
            alerts.push(ThresholdAlert {
                metric: "cpu".to_string(),
                severity: "warning".to_string(),
                message: format!(
                    "CPU 使用率 {:.1}% 达到预警阈值 ({:.0}%)",
                    self.cpu.usage_pct, thresholds.cpu_warn
                ),
            });
        }

        if self.memory.used_pct >= thresholds.mem_crit {
            alerts.push(ThresholdAlert {
                metric: "memory".to_string(),
                severity: "critical".to_string(),
                message: format!(
                    "内存使用率 {:.1}% 达到严重告警阈值 ({:.0}%)",
                    self.memory.used_pct, thresholds.mem_crit
                ),
            });
        } else if self.memory.used_pct >= thresholds.mem_warn {
            alerts.push(ThresholdAlert {
                metric: "memory".to_string(),
                severity: "warning".to_string(),
                message: format!(
                    "内存使用率 {:.1}% 达到预警阈值 ({:.0}%)",
                    self.memory.used_pct, thresholds.mem_warn
                ),
            });
        }

        if self.disk.root_used_pct >= thresholds.disk_crit {
            alerts.push(ThresholdAlert {
                metric: "disk".to_string(),
                severity: "critical".to_string(),
                message: format!(
                    "根分区使用率 {:.1}% 达到严重告警阈值 ({:.0}%)",
                    self.disk.root_used_pct, thresholds.disk_crit
                ),
            });
        } else if self.disk.root_used_pct >= thresholds.disk_warn {
            alerts.push(ThresholdAlert {
                metric: "disk".to_string(),
                severity: "warning".to_string(),
                message: format!(
                    "根分区使用率 {:.1}% 达到预警阈值 ({:.0}%)",
                    self.disk.root_used_pct, thresholds.disk_warn
                ),
            });
        }

        alerts
    }
}

/// Time-series metric point stored in SQLite and returned for trend charts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MetricHistoryPoint {
    pub ts: i64,
    pub collected_at: String,
    pub cpu_pct: f64,
    pub cpu_user: f64,
    pub cpu_sys: f64,
    pub load_1m: f64,
    pub load_5m: f64,
    pub load_15m: f64,
    pub mem_pct: f64,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub disk_pct: f64,
    pub disk_read_kbs: f64,
    pub disk_write_kbs: f64,
    pub net_rx_kbs: f64,
    pub net_tx_kbs: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MetricHistoryResponse {
    #[serde(default = "default_node_id")]
    pub node_id: String,
    pub range: String,
    pub start_ts: i64,
    pub end_ts: i64,
    pub points: Vec<MetricHistoryPoint>,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
    pub total_stored: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RecentLogin {
    pub time: String,
    pub method: String,
    pub user: String,
    pub ip: String,
}

/// One node in a reconstructed parent-child process attack chain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProcessNode {
    pub pid: u32,
    pub ppid: u32,
    pub user: String,
    pub comm: String,
    pub exe: String,
    pub cmdline: String,
}

/// Action descriptor attached to a finding for one-click remediation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemediationAction {
    #[serde(rename = "type")]
    pub action_type: String,
    pub target: String,
    pub label: String,
}

/// Inbound API payload for executing a whitelisted remediation action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemediationRequest {
    #[serde(rename = "type")]
    pub action_type: String,
    pub target: String,
    #[serde(default)]
    pub node_id: Option<String>,
}

/// Result returned after executing a whitelisted remediation action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemediationResult {
    pub ok: bool,
    pub action_type: String,
    pub target: String,
    pub message: String,
    pub command: String,
    pub duration_ms: u64,
    pub executed_at: String,
}

/// Individual security finding emitted by an HIDS detector.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub evidence: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_tree: Option<Vec<ProcessNode>>,
    pub remediation: String,
    pub action: Option<RemediationAction>,
}

/// Output of a single HIDS detection module.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DetectorResult {
    pub detector: String,
    pub title: String,
    pub status: DetectorStatus,
    pub risk_score_deduct: u32,
    pub summary: String,
    #[serde(default = "default_security_engine")]
    pub engine: String,
    pub duration_ms: u64,
    pub checked_at: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recent_logins: Vec<RecentLogin>,
    #[serde(default)]
    pub findings: Vec<Finding>,
}

fn default_security_engine() -> String {
    "hostlens-rs/native".to_string()
}

/// Aggregated result across all 6 HIDS detectors.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecurityScanResult {
    #[serde(default = "default_node_id")]
    pub node_id: String,
    pub timestamp: i64,
    pub scanned_at: String,
    pub trigger: String,
    pub duration_ms: u64,
    pub score: u32,
    pub total_findings: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub detectors: Vec<DetectorResult>,
}

impl SecurityScanResult {
    /// Construct an aggregated scan result and compute overall security score and counts.
    pub fn from_detectors(
        node_id: impl Into<String>,
        trigger: impl Into<String>,
        duration_ms: u64,
        detectors: Vec<DetectorResult>,
    ) -> Self {
        let mut total_deduct: u32 = 0;
        let mut total_findings: usize = 0;
        let mut critical_count: usize = 0;
        let mut high_count: usize = 0;

        for det in &detectors {
            total_deduct = total_deduct.saturating_add(det.risk_score_deduct);
            total_findings += det.findings.len();
            for finding in &det.findings {
                match finding.severity {
                    Severity::Critical => critical_count += 1,
                    Severity::High => high_count += 1,
                    _ => {}
                }
            }
        }

        let score = 100u32.saturating_sub(total_deduct.min(100));
        Self {
            node_id: node_id.into(),
            timestamp: now_unix(),
            scanned_at: now_iso(),
            trigger: trigger.into(),
            duration_ms,
            score,
            total_findings,
            critical_count,
            high_count,
            detectors,
        }
    }
}

/// Audit log record persisted in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: i64,
    pub created_at: String,
    #[serde(default = "default_node_id")]
    pub node_id: String,
    pub category: String,
    pub action_type: String,
    pub target: String,
    pub status: String,
    pub message: String,
    pub command: String,
    #[serde(default)]
    pub remote_addr: String,
}

/// Real-time file integrity alert emitted by Linux `inotify` within milliseconds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FimRealtimeEvent {
    #[serde(default = "default_node_id")]
    pub node_id: String,
    pub path: String,
    pub event_kind: String,
    pub detected_at: String,
    pub timestamp: i64,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_hash: Option<String>,
    pub severity: Severity,
    pub message: String,
}

/// Real-time Server-Sent Events (SSE) envelope broadcast to web clients.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum RealtimeEvent {
    Connected {
        version: String,
        mode: NodeMode,
        node_id: String,
        timestamp: i64,
    },
    MetricsUpdate(Box<MetricSnapshot>),
    SecurityUpdate(Box<SecurityScanResult>),
    FimRealtimeAlert(FimRealtimeEvent),
    NodeUpdate(NodeSummary),
    Heartbeat {
        timestamp: i64,
    },
}

impl RealtimeEvent {
    /// SSE event name matching `GET /api/events/stream`.
    pub fn event_name(&self) -> &'static str {
        match self {
            Self::Connected { .. } => "connected",
            Self::MetricsUpdate(_) => "metrics_update",
            Self::SecurityUpdate(_) => "security_update",
            Self::FimRealtimeAlert(_) => "fim_realtime_alert",
            Self::NodeUpdate(_) => "node_update",
            Self::Heartbeat { .. } => "heartbeat",
        }
    }
}

/// Payload sent by remote `hostlens agent` instances to `POST /api/nodes/ingest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AgentIngestPayload {
    pub node: NodeSummary,
    #[serde(default)]
    pub metrics: Option<MetricSnapshot>,
    #[serde(default)]
    pub security: Option<SecurityScanResult>,
    #[serde(default)]
    pub fim_events: Vec<FimRealtimeEvent>,
}

/// Supported notification webhook channel formats.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebhookChannel {
    #[default]
    Generic,
    Feishu,
    Dingtalk,
    Wecom,
    Discord,
    Telegram,
}

fn default_webhook_cooldown() -> u64 {
    300
}

fn default_true() -> bool {
    true
}

/// Multi-channel Webhook alert target configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebhookTarget {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub channel: WebhookChannel,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub min_severity: Severity,
    #[serde(default = "default_webhook_cooldown")]
    pub cooldown_sec: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat_id: Option<String>,
}

/// Logical category of a YAML HIDS detection rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    SshBruteForce,
    ReverseShell,
    CronPersistence,
    TempExecPath,
    SuspiciousSshKey,
    MaliciousProcess,
    PrivilegeEscalation,
    FileIntegrity,
}

/// Single YAML-defined HIDS detection signature.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuleEntry {
    pub id: String,
    pub name: String,
    pub category: RuleCategory,
    pub severity: Severity,
    pub pattern: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Complete YAML HIDS ruleset loaded from `rules/builtin_rules.yaml` or external files.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RuleSet {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub ssh_failure_patterns: Vec<RuleEntry>,
    #[serde(default)]
    pub reverse_shell_patterns: Vec<RuleEntry>,
    #[serde(default)]
    pub cron_persistence_patterns: Vec<RuleEntry>,
    #[serde(default)]
    pub suspicious_ssh_key_patterns: Vec<RuleEntry>,
    #[serde(default)]
    pub malicious_process_patterns: Vec<RuleEntry>,
    #[serde(default)]
    pub sudoers_danger_patterns: Vec<RuleEntry>,
    #[serde(default)]
    pub high_risk_temp_dirs: Vec<String>,
    #[serde(default)]
    pub interactive_shells: Vec<String>,
    #[serde(default)]
    pub default_fim_paths: Vec<String>,
}

impl RuleSet {
    /// Flatten all regex rule entries across every detection category.
    pub fn all_rules(&self) -> Vec<&RuleEntry> {
        self.ssh_failure_patterns
            .iter()
            .chain(self.reverse_shell_patterns.iter())
            .chain(self.cron_persistence_patterns.iter())
            .chain(self.suspicious_ssh_key_patterns.iter())
            .chain(self.malicious_process_patterns.iter())
            .chain(self.sudoers_danger_patterns.iter())
            .collect()
    }
}
