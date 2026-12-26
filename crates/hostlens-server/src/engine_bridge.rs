use std::sync::{Arc, RwLock};
use std::time::Instant;

use anyhow::Result;
use hostlens_core::{
    models::now_iso, HostInfo, HostLensConfig, MetricSnapshot, RemediationResult, RuleEngine,
    SecurityScanResult, ThresholdConfig,
};
use hostlens_engine::{
    collect_fim_targets, current_process_rss_kb, HostLensEngine, SandboxActionReport,
};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tracing::warn;

/// Result of a sandbox demo action (`stress`, `simulate`, or `cleanup`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DemoActionResult {
    pub ok: bool,
    pub action: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub demo_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revshell_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ghost_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_sec: Option<u64>,
    pub duration_ms: u64,
    pub executed_at: String,
}

impl DemoActionResult {
    fn from_sandbox_report(report: SandboxActionReport, duration_ms: u64) -> Self {
        let pid = report.revshell_pid.or(report.ghost_pid);
        Self {
            ok: report.ok,
            action: report.action,
            message: report.message,
            pid,
            demo_ip: report.demo_ip,
            revshell_pid: report.revshell_pid,
            ghost_pid: report.ghost_pid,
            duration_sec: report.duration_sec,
            duration_ms,
            executed_at: report.executed_at,
        }
    }

    fn error(action: &str, message: String, duration_ms: u64) -> Self {
        Self {
            ok: false,
            action: action.to_string(),
            message,
            pid: None,
            demo_ip: None,
            revshell_pid: None,
            ghost_pid: None,
            duration_sec: None,
            duration_ms,
            executed_at: now_iso(),
        }
    }
}

/// Handle returned when a real-time Linux `inotify` FIM watcher is started.
pub struct FimWatcherHandle {
    pub active: bool,
    pub watched_count: usize,
    pub receiver: Option<broadcast::Receiver<hostlens_core::FimRealtimeEvent>>,
}

/// Engine abstraction separating Hub/Agent server orchestration from OS probes.
/// Production uses `NativeEngine` backed by `hostlens_engine::HostLensEngine`.
pub trait HostEngine: Send + Sync {
    fn collect_metrics(
        &self,
        config: &HostLensConfig,
        thresholds: &ThresholdConfig,
        fim_active: bool,
    ) -> MetricSnapshot;

    fn run_security_scan(
        &self,
        config: &HostLensConfig,
        rules: &RuleEngine,
        thresholds: &ThresholdConfig,
        trigger: &str,
    ) -> SecurityScanResult;

    fn remediate(
        &self,
        config: &HostLensConfig,
        action_type: &str,
        target: &str,
    ) -> RemediationResult;

    fn demo_stress(&self, config: &HostLensConfig, duration_sec: u64) -> DemoActionResult;
    fn demo_simulate(&self, config: &HostLensConfig) -> DemoActionResult;
    fn demo_simulate_detached(&self, config: &HostLensConfig) -> DemoActionResult;
    fn demo_cleanup(&self, config: &HostLensConfig) -> DemoActionResult;

    fn start_fim_watcher(&self, _config: &HostLensConfig) -> FimWatcherHandle {
        FimWatcherHandle {
            active: false,
            watched_count: 0,
            receiver: None,
        }
    }

    fn update_thresholds(&self, _thresholds: &ThresholdConfig) {}

    fn local_host_info(&self) -> HostInfo {
        hostlens_engine::local_host_info()
    }

    fn self_rss_kb(&self) -> u64 {
        current_process_rss_kb()
    }
}

/// Production engine directly backed by `hostlens_engine::HostLensEngine`.
pub struct NativeEngine {
    inner: HostLensEngine,
}

impl NativeEngine {
    pub fn new(config: HostLensConfig, rules: Arc<RwLock<RuleEngine>>) -> Result<Arc<Self>> {
        let inner = HostLensEngine::new(config, rules)?;
        Ok(Arc::new(Self { inner }))
    }
}

impl HostEngine for NativeEngine {
    fn collect_metrics(
        &self,
        _config: &HostLensConfig,
        thresholds: &ThresholdConfig,
        _fim_active: bool,
    ) -> MetricSnapshot {
        self.inner.update_thresholds(thresholds.clone());
        self.inner.collect_metrics()
    }

    fn run_security_scan(
        &self,
        _config: &HostLensConfig,
        _rules: &RuleEngine,
        thresholds: &ThresholdConfig,
        trigger: &str,
    ) -> SecurityScanResult {
        self.inner.update_thresholds(thresholds.clone());
        self.inner.run_security_scan(trigger)
    }

    fn remediate(
        &self,
        _config: &HostLensConfig,
        action_type: &str,
        target: &str,
    ) -> RemediationResult {
        self.inner.remediate(action_type, target)
    }

    fn demo_stress(&self, _config: &HostLensConfig, duration_sec: u64) -> DemoActionResult {
        let t0 = Instant::now();
        match self.inner.stress_test(duration_sec) {
            Ok(report) => {
                DemoActionResult::from_sandbox_report(report, t0.elapsed().as_millis() as u64)
            }
            Err(err) => {
                DemoActionResult::error("stress", err.to_string(), t0.elapsed().as_millis() as u64)
            }
        }
    }

    fn demo_simulate(&self, _config: &HostLensConfig) -> DemoActionResult {
        let t0 = Instant::now();
        match self.inner.simulate_attack() {
            Ok(report) => {
                DemoActionResult::from_sandbox_report(report, t0.elapsed().as_millis() as u64)
            }
            Err(err) => DemoActionResult::error(
                "simulate",
                err.to_string(),
                t0.elapsed().as_millis() as u64,
            ),
        }
    }

    fn demo_simulate_detached(&self, _config: &HostLensConfig) -> DemoActionResult {
        let t0 = Instant::now();
        match self.inner.simulate_attack_detached() {
            Ok(report) => {
                DemoActionResult::from_sandbox_report(report, t0.elapsed().as_millis() as u64)
            }
            Err(err) => DemoActionResult::error(
                "simulate",
                err.to_string(),
                t0.elapsed().as_millis() as u64,
            ),
        }
    }

    fn demo_cleanup(&self, _config: &HostLensConfig) -> DemoActionResult {
        let t0 = Instant::now();
        match self.inner.cleanup_attack() {
            Ok(report) => {
                DemoActionResult::from_sandbox_report(report, t0.elapsed().as_millis() as u64)
            }
            Err(err) => {
                DemoActionResult::error("cleanup", err.to_string(), t0.elapsed().as_millis() as u64)
            }
        }
    }

    fn start_fim_watcher(&self, config: &HostLensConfig) -> FimWatcherHandle {
        match self.inner.start_fim_watcher() {
            Ok(rx) => {
                let active = self.inner.fim_watcher_active();
                let watched_count = if active {
                    collect_fim_targets(&config.fim_paths, &config.sandbox_dir).len()
                } else {
                    0
                };
                FimWatcherHandle {
                    active,
                    watched_count,
                    receiver: Some(rx),
                }
            }
            Err(err) => {
                warn!(error = %err, "failed to start native inotify FIM watcher");
                FimWatcherHandle {
                    active: false,
                    watched_count: 0,
                    receiver: None,
                }
            }
        }
    }

    fn update_thresholds(&self, thresholds: &ThresholdConfig) {
        self.inner.update_thresholds(thresholds.clone());
    }

    fn local_host_info(&self) -> HostInfo {
        self.inner.local_host_info()
    }

    fn self_rss_kb(&self) -> u64 {
        current_process_rss_kb()
    }
}

#[cfg(test)]
pub struct MockEngine;

#[cfg(test)]
impl MockEngine {
    pub fn new() -> Arc<Self> {
        Arc::new(Self)
    }
}

#[cfg(test)]
impl HostEngine for MockEngine {
    fn collect_metrics(
        &self,
        config: &HostLensConfig,
        thresholds: &ThresholdConfig,
        fim_active: bool,
    ) -> MetricSnapshot {
        use hostlens_core::{
            models::now_unix, CpuMetrics, DiskMetrics, MemoryMetrics, NetworkMetrics,
            ProcessSummary,
        };
        let mut snap = MetricSnapshot {
            node_id: config.node_id.clone(),
            collected_at: now_iso(),
            timestamp: now_unix(),
            duration_ms: 2,
            engine: "hostlens-rs/procfs".to_string(),
            collector_rss_kb: 8192,
            fim_watcher_active: fim_active,
            host: HostInfo {
                hostname: "mock-host".to_string(),
                ip: "127.0.0.1".to_string(),
                os: "Linux".to_string(),
                kernel: "6.1.0".to_string(),
                arch: "x86_64".to_string(),
                uptime_sec: 3600,
            },
            cpu: CpuMetrics {
                usage_pct: 12.5,
                user_pct: 9.0,
                sys_pct: 3.5,
                iowait_pct: 0.2,
                cores: 4,
                model: "Mock CPU".to_string(),
                load_1m: 0.25,
                load_5m: 0.20,
                load_15m: 0.15,
            },
            memory: MemoryMetrics {
                total_mb: 4096,
                used_mb: 1024,
                avail_mb: 3072,
                used_pct: 25.0,
                swap_total_mb: 0,
                swap_used_mb: 0,
                swap_pct: 0.0,
            },
            disk: DiskMetrics {
                root_total_gb: 50.0,
                root_used_gb: 15.0,
                root_avail_gb: 35.0,
                root_used_pct: 30.0,
                read_kbs: 5.0,
                write_kbs: 8.0,
                partitions: Vec::new(),
            },
            network: NetworkMetrics {
                rx_kbs: 10.0,
                tx_kbs: 4.0,
            },
            processes: ProcessSummary {
                total: 90,
                running: 2,
                sleeping: 88,
                stopped: 0,
                zombie: 0,
            },
            services: Vec::new(),
            hosted_endpoints: Vec::new(),
            top_processes: Vec::new(),
            top_mem_processes: Vec::new(),
            listening_ports: Vec::new(),
            threshold_alerts: Vec::new(),
        };
        snap.threshold_alerts = snap.evaluate_thresholds(thresholds);
        snap
    }

    fn run_security_scan(
        &self,
        config: &HostLensConfig,
        _rules: &RuleEngine,
        _thresholds: &ThresholdConfig,
        trigger: &str,
    ) -> SecurityScanResult {
        use hostlens_core::{DetectorResult, DetectorStatus};
        let now = now_iso();
        let detectors = [
            ("abnormal_login", "异常登录与暴力破解检测"),
            ("backdoor_users", "后门账户与计划任务持久化检测"),
            ("reverse_shell", "反弹 Shell 与异常外连检测"),
            ("privilege_escalation", "SUID 与 Sudoers 提权检测"),
            ("malicious_processes", "恶意驻留与伪装进程检测"),
            ("file_integrity", "关键系统文件完整性校验 (FIM)"),
        ]
        .into_iter()
        .map(|(id, title)| DetectorResult {
            detector: id.to_string(),
            title: title.to_string(),
            status: DetectorStatus::Ok,
            risk_score_deduct: 0,
            summary: "未发现异常风险".to_string(),
            engine: "hostlens-rs/native".to_string(),
            duration_ms: 1,
            checked_at: now.clone(),
            recent_logins: Vec::new(),
            findings: Vec::new(),
        })
        .collect();
        SecurityScanResult::from_detectors(
            config.node_id.clone(),
            trigger.to_string(),
            6,
            detectors,
        )
    }

    fn remediate(
        &self,
        _config: &HostLensConfig,
        action_type: &str,
        target: &str,
    ) -> RemediationResult {
        RemediationResult {
            ok: true,
            action_type: action_type.to_string(),
            target: target.to_string(),
            message: format!("mock remediated {action_type} {target}"),
            command: format!("{action_type} {target}"),
            duration_ms: 1,
            executed_at: now_iso(),
        }
    }

    fn demo_stress(&self, _config: &HostLensConfig, duration_sec: u64) -> DemoActionResult {
        DemoActionResult {
            ok: true,
            action: "stress".into(),
            message: format!("mock stress {duration_sec}s"),
            pid: Some(4242),
            demo_ip: None,
            revshell_pid: None,
            ghost_pid: None,
            duration_sec: Some(duration_sec),
            duration_ms: 1,
            executed_at: now_iso(),
        }
    }

    fn demo_simulate(&self, _config: &HostLensConfig) -> DemoActionResult {
        DemoActionResult {
            ok: true,
            action: "simulate".into(),
            message: "mock simulate ok".into(),
            pid: None,
            demo_ip: Some("198.51.100.88".into()),
            revshell_pid: None,
            ghost_pid: None,
            duration_sec: None,
            duration_ms: 1,
            executed_at: now_iso(),
        }
    }

    fn demo_simulate_detached(&self, config: &HostLensConfig) -> DemoActionResult {
        self.demo_simulate(config)
    }

    fn demo_cleanup(&self, _config: &HostLensConfig) -> DemoActionResult {
        DemoActionResult {
            ok: true,
            action: "cleanup".into(),
            message: "mock cleanup ok".into(),
            pid: None,
            demo_ip: None,
            revshell_pid: None,
            ghost_pid: None,
            duration_sec: None,
            duration_ms: 1,
            executed_at: now_iso(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn native_engine_bridge_collects_and_scans_with_isolated_tempdir() {
        let dir = tempdir().expect("tempdir");
        let cfg = HostLensConfig {
            data_dir: dir.path().join("data").display().to_string(),
            sandbox_dir: dir.path().join("sandbox").display().to_string(),
            fim_paths: Vec::new(),
            enable_inotify_fim: false,
            ..HostLensConfig::default()
        };
        let rules = Arc::new(RwLock::new(
            RuleEngine::from_builtin().expect("builtin rules"),
        ));
        let engine = NativeEngine::new(cfg.clone(), Arc::clone(&rules)).expect("native engine");

        let snap = engine.collect_metrics(&cfg, &cfg.thresholds, false);
        assert_eq!(snap.node_id, "local");
        assert!(snap.cpu.cores >= 1);

        let rules_snap = rules.read().unwrap().clone();
        let scan = engine.run_security_scan(&cfg, &rules_snap, &cfg.thresholds, "test");
        assert_eq!(scan.detectors.len(), 6);
        assert!(scan.score <= 100);
    }
}
