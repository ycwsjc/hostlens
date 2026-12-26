//! Shared domain models, YAML configuration, and hot-reloadable HIDS rule engine
//! for HostLens v2.

pub mod config;
pub mod error;
pub mod models;
pub mod rules;

pub use config::{HostLensConfig, MonitoredEndpointConfig, ThresholdConfig};
pub use error::CoreError;
pub use models::{
    AgentIngestPayload, AuditEntry, CpuMetrics, DetectorResult, DetectorStatus, DiskMetrics,
    EndpointProbe, FimRealtimeEvent, Finding, HostInfo, ListeningPort, MemoryMetrics,
    MetricHistoryPoint, MetricHistoryResponse, MetricSnapshot, NetworkMetrics, NodeMode,
    NodeStatus, NodeSummary, PartitionInfo, ProcessNode, ProcessSummary, RealtimeEvent,
    RecentLogin, RemediationAction, RemediationRequest, RemediationResult, RuleCategory, RuleEntry,
    RuleSet, SecurityScanResult, ServiceStatus, Severity, ThresholdAlert, TopProcess,
    WebhookChannel, WebhookTarget,
};
#[cfg(target_os = "linux")]
pub use rules::BUILTIN_RULES_YAML;
pub use rules::{builtin_rules_yaml, RuleEngine, RuleEngineInfo, RuleMatch, SshFailureMatch};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::thread;
    use std::time::Duration;
    use tempfile::tempdir;

    #[test]
    fn default_config_is_sanitized_and_valid() {
        let cfg = HostLensConfig::default();
        assert_eq!(cfg.bind_addr, "127.0.0.1:28090");
        assert_eq!(cfg.node_id, "local");
        assert!(cfg.effective_api_token().is_none());
        assert!(!cfg.allow_private_webhooks);
        assert!(!cfg.enable_demo_endpoints);
        assert!(!cfg.trust_proxy_headers);
        assert!(cfg.monitored_endpoints.is_empty());
        assert_eq!(cfg.protected_users, vec!["root".to_string()]);
        assert_eq!(
            cfg.protected_ips,
            vec!["127.0.0.1".to_string(), "::1".to_string()]
        );
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn config_example_yaml_loads_and_validates() {
        let example = include_str!("../../../config.example.yaml");
        let cfg = HostLensConfig::from_yaml_str(example).expect("config.example.yaml should parse");
        assert_eq!(cfg.bind_addr, "127.0.0.1:28090");
        assert_eq!(cfg.thresholds.ssh_fail_threshold, 5);
        assert!(cfg.enable_inotify_fim);
        assert!(!cfg.allow_private_webhooks);
        assert!(!cfg.enable_demo_endpoints);
        assert!(!cfg.trust_proxy_headers);
        assert!(cfg.fim_paths.contains(&"/etc/passwd".to_string()));
    }

    #[test]
    fn threshold_validation_rejects_inverted_bounds() {
        let bad = ThresholdConfig {
            cpu_warn: 95.0,
            cpu_crit: 90.0,
            ..ThresholdConfig::default()
        };
        assert!(bad.validate().is_err());

        let zero_ssh = ThresholdConfig {
            ssh_fail_threshold: 0,
            ..ThresholdConfig::default()
        };
        assert!(zero_ssh.validate().is_err());
    }

    #[derive(serde::Deserialize)]
    struct RuleFixtures {
        ssh_failure_positive: String,
        ssh_failure_negative: String,
        reverse_shell_positives: Vec<String>,
        reverse_shell_negative: String,
        cron_positives: Vec<String>,
        cron_negatives: Vec<String>,
        ssh_key_positive: String,
        ssh_key_negative: String,
        malicious_proc_positives: Vec<String>,
        sudoers_positive: String,
        sudoers_negative: String,
    }

    fn load_fixtures() -> RuleFixtures {
        #[cfg(target_os = "linux")]
        let yaml = include_str!("../tests/rule_fixtures.yaml").to_string();
        #[cfg(not(target_os = "linux"))]
        let yaml = fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/rule_fixtures.yaml"),
        )
        .expect("read rule_fixtures.yaml");
        serde_yaml::from_str(&yaml).expect("parse rule_fixtures.yaml")
    }

    #[test]
    fn builtin_rule_engine_matches_all_threat_categories_without_false_positives() {
        let engine = RuleEngine::from_builtin().expect("builtin rules should compile");
        let info = engine.metadata();
        assert!(info.total_rules >= 20);
        assert_eq!(info.total_rules, info.enabled_rules);
        let fixtures = load_fixtures();

        // 1. SSH failure extraction
        let ssh_hit = engine
            .match_ssh_failure(&fixtures.ssh_failure_positive)
            .expect("should match SSH failure");
        assert_eq!(ssh_hit.ip, "198.51.100.88");
        assert_eq!(ssh_hit.user, "admin");
        assert!(engine
            .match_ssh_failure(&fixtures.ssh_failure_negative)
            .is_none());

        // 2. Reverse shell detection
        for sample in &fixtures.reverse_shell_positives {
            assert!(
                !engine.match_reverse_shell(sample).is_empty(),
                "expected match for {sample}"
            );
        }
        assert!(engine
            .match_reverse_shell(&fixtures.reverse_shell_negative)
            .is_empty());

        // 3. Cron persistence detection (0 false positives on benign jobs)
        for sample in &fixtures.cron_positives {
            assert!(
                !engine.match_cron_line(sample).is_empty(),
                "expected cron hit for {sample}"
            );
        }
        for sample in &fixtures.cron_negatives {
            assert!(
                engine.match_cron_line(sample).is_empty(),
                "unexpected cron hit for {sample}"
            );
        }

        // 4. Suspicious SSH keys
        assert!(!engine.match_ssh_key(&fixtures.ssh_key_positive).is_empty());
        assert!(engine.match_ssh_key(&fixtures.ssh_key_negative).is_empty());

        // 5. Malicious / masqueraded process & temp directories
        for sample in &fixtures.malicious_proc_positives {
            assert!(!engine.match_malicious_process(sample).is_empty());
        }
        assert!(engine.is_high_risk_temp_path("/tmp/payload.bin"));
        assert!(!engine.is_high_risk_temp_path("/usr/bin/python3"));
        assert!(engine.is_interactive_shell("bash"));
        assert!(!engine.is_interactive_shell("nginx"));

        // 6. Sudoers privilege escalation
        assert!(!engine
            .match_sudoers_line(&fixtures.sudoers_positive)
            .is_empty());
        assert!(engine
            .match_sudoers_line(&fixtures.sudoers_negative)
            .is_empty());
    }

    #[test]
    fn rule_engine_hot_reloads_when_yaml_changes() {
        let dir = tempdir().expect("tempdir");
        let rules_file = dir.path().join("rules.yaml");
        let builtin_yaml = builtin_rules_yaml().expect("load builtin yaml");
        fs::write(&rules_file, builtin_yaml.as_ref()).expect("write initial rules");

        let mut engine = RuleEngine::load_from_file(&rules_file).expect("load rules");
        assert!(!engine.reload_if_changed().expect("no change check"));
        assert!(engine.match_reverse_shell("custom_evil_beacon").is_empty());

        // Sleep briefly so filesystem mtime advances reliably across platforms.
        thread::sleep(Duration::from_millis(50));
        let updated = format!("{builtin_yaml}\n# appended test reload\n").replace(
            "pattern: 'hostlens_demo_revshell'",
            "pattern: 'hostlens_demo_revshell|custom_evil_beacon'",
        );
        fs::write(&rules_file, updated).expect("write updated rules");

        assert!(engine.reload_if_changed().expect("reload should trigger"));
        assert!(!engine.match_reverse_shell("custom_evil_beacon").is_empty());
    }

    #[test]
    fn security_scan_score_and_realtime_event_serialization() {
        let det = DetectorResult {
            detector: "reverse_shell".to_string(),
            title: "反弹 Shell 检测".to_string(),
            status: DetectorStatus::Critical,
            risk_score_deduct: 25,
            summary: "检测到 1 个高危反弹 Shell".to_string(),
            engine: "hostlens-rs/native".to_string(),
            duration_ms: 4,
            checked_at: models::now_iso(),
            recent_logins: Vec::new(),
            findings: vec![Finding {
                id: "revshell-999".to_string(),
                rule_id: Some("revshell-dev-tcp".to_string()),
                severity: Severity::Critical,
                title: "反弹 Shell".to_string(),
                detail: "test".to_string(),
                evidence: Default::default(),
                process_tree: Some(vec![ProcessNode {
                    pid: 999,
                    ppid: 1,
                    user: "root".to_string(),
                    comm: "bash".to_string(),
                    exe: "/usr/bin/bash".to_string(),
                    cmdline: "bash -i".to_string(),
                }]),
                remediation: "kill".to_string(),
                action: Some(RemediationAction {
                    action_type: "kill_process".to_string(),
                    target: "999".to_string(),
                    label: "一键终止进程".to_string(),
                }),
            }],
        };

        let scan = SecurityScanResult::from_detectors("local", "manual", 12, vec![det]);
        assert_eq!(scan.score, 75);
        assert_eq!(scan.total_findings, 1);
        assert_eq!(scan.critical_count, 1);
        assert_eq!(scan.high_count, 0);

        let ev = RealtimeEvent::SecurityUpdate(Box::new(scan));
        assert_eq!(ev.event_name(), "security_update");
        let json = serde_json::to_string(&ev).expect("serialize SSE event");
        assert!(json.contains("\"event\":\"security_update\""));
        assert!(json.contains("\"type\":\"kill_process\""));
    }
}
