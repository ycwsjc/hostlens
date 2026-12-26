//! Six pure-Rust, YAML-rule-driven Host Intrusion Detection (HIDS) detectors.
//!
//! 1. `abnormal_login` — cross-distro `/var/log/secure` & `/var/log/auth.log` SSH brute-force
//! 2. `backdoor_users` — UID=0, empty shadow passwords, user baseline drift, SSH keys, cron persistence
//! 3. `reverse_shell` — `/proc/net/tcp{,6}` active socket inode <-> `/proc/<pid>/fd/{0,1,2}` + YAML payload + ProcessNode attack chain
//! 4. `privilege_escalation` — pure-Rust SUID baseline comparison + `/etc/sudoers.d/*` YAML scan
//! 5. `malicious_processes` — `(deleted)` memory-resident binaries, temp-dir execution, kernel thread masquerading + ProcessNode attack chain
//! 6. `file_integrity` — pure-Rust `sha2::Sha256` + permission verification against FIM baseline

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::json;

use hostlens_core::models::now_iso;
use hostlens_core::{
    DetectorResult, DetectorStatus, Finding, HostLensConfig, RemediationAction, RuleEngine,
    SecurityScanResult, Severity,
};

use crate::fim_watcher::{
    ensure_sandbox_config, file_perm_octal, fim_baseline_path, init_fim_baseline,
    load_fim_baseline, sandbox_conf_path, sha256_file,
};
use crate::metrics::{default_gateway_ip, local_non_loopback_ips};
use crate::procfs::{
    is_interactive_login_shell, parse_passwd, parse_recent_ssh_logins, parse_shadow,
};

#[cfg(target_os = "linux")]
use crate::procfs::{
    build_uid_map, parse_proc_net_table, parse_proc_pid_stat, parse_proc_status_uid,
    parse_socket_inode_link, read_proc_cmdline_linux, read_process_tree_linux, ProcNetSocket,
};

pub const SUID_BASELINE_FILENAME: &str = "suid_baseline.txt";
pub const USERS_BASELINE_FILENAME: &str = "users_baseline.txt";
const MAX_AUTH_LOG_TAIL_BYTES: u64 = 512 * 1024;
const MAX_AUTH_LOG_LINES: usize = 2000;

/// Execute all 6 HIDS detectors and return an aggregated `SecurityScanResult`.
pub fn run_all_detectors(
    config: &HostLensConfig,
    rules: &RuleEngine,
    trigger: &str,
) -> SecurityScanResult {
    let t0 = Instant::now();
    let detectors = vec![
        detect_abnormal_login(config, rules),
        detect_backdoor_users(config, rules),
        detect_reverse_shell(config, rules),
        detect_privilege_escalation(config, rules),
        detect_malicious_processes(config, rules),
        detect_file_integrity(config),
    ];
    let total_ms = t0.elapsed().as_millis() as u64;
    SecurityScanResult::from_detectors(&config.node_id, trigger, total_ms, detectors)
}

/// Check whether an IP string belongs to the dynamic anti-self-lock protection set
/// (loopback, unspecified, configured `protected_ips`, all non-loopback host NIC IPs, and default gateway).
pub fn is_protected_ip(ip_str: &str, config: &HostLensConfig) -> bool {
    let trimmed = ip_str.trim();
    if trimmed.is_empty() {
        return true;
    }
    if config.protected_ips.iter().any(|p| p.trim() == trimmed) {
        return true;
    }
    let Ok(ip) = trimmed.parse::<IpAddr>() else {
        return false;
    };
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    if let Some(gw) = default_gateway_ip() {
        if IpAddr::V4(gw) == ip {
            return true;
        }
    }
    local_non_loopback_ips()
        .into_iter()
        .any(|local| local == ip)
}

// ============================================================================
// Detector 01: Abnormal Login & SSH Brute-Force Detection
// ============================================================================

pub fn detect_abnormal_login(config: &HostLensConfig, rules: &RuleEngine) -> DetectorResult {
    let t0 = Instant::now();
    let threshold = config.thresholds.ssh_fail_threshold.max(1);

    #[cfg(target_os = "linux")]
    let log_path = resolve_auth_log_path();
    #[cfg(not(target_os = "linux"))]
    let log_path: Option<PathBuf> = None;

    let mut result = if let Some(path) = log_path {
        let content = read_tail_lines(&path, MAX_AUTH_LOG_TAIL_BYTES, MAX_AUTH_LOG_LINES);
        let blocked_fetcher = |has_suspects: bool| -> HashSet<String> {
            if has_suspects {
                query_blocked_ips_linux()
            } else {
                HashSet::new()
            }
        };
        analyze_auth_log_text(
            &content,
            &path.display().to_string(),
            threshold,
            rules,
            blocked_fetcher,
            |ip| is_protected_ip(ip, config),
        )
    } else {
        DetectorResult {
            detector: "abnormal_login".to_string(),
            title: "异常登录与 SSH 爆破检测".to_string(),
            status: DetectorStatus::Ok,
            risk_score_deduct: 0,
            summary: format!("未检测到超过阈值（{threshold} 次）的未封禁 SSH 暴力破解来源"),
            engine: "hostlens-rs/native".to_string(),
            duration_ms: 0,
            checked_at: now_iso(),
            recent_logins: Vec::new(),
            findings: Vec::new(),
        }
    };

    result.duration_ms = t0.elapsed().as_millis() as u64;
    result
}

/// Pure auth-log analyzer shared by Linux production scans and cross-platform unit tests.
pub fn analyze_auth_log_text<FB, FP>(
    content: &str,
    log_source: &str,
    threshold: u32,
    rules: &RuleEngine,
    fetch_blocked_ips: FB,
    is_protected: FP,
) -> DetectorResult
where
    FB: FnOnce(bool) -> HashSet<String>,
    FP: Fn(&str) -> bool,
{
    struct SuspectAcc {
        count: u32,
        users: Vec<String>,
        sample_log: String,
        rule_id: String,
        rule_name: String,
    }

    let mut by_ip: HashMap<String, SuspectAcc> = HashMap::new();

    for line in content.lines() {
        if let Some(hit) = rules.match_ssh_failure(line) {
            let acc = by_ip.entry(hit.ip).or_insert_with(|| SuspectAcc {
                count: 0,
                users: Vec::new(),
                sample_log: String::new(),
                rule_id: hit.rule_id.clone(),
                rule_name: hit.rule_name.clone(),
            });
            acc.count = acc.count.saturating_add(1);
            acc.sample_log = line.trim().to_string();
            acc.rule_id = hit.rule_id;
            acc.rule_name = hit.rule_name;
            if !hit.user.is_empty()
                && !acc.users.iter().any(|u| u == &hit.user)
                && acc.users.len() < 12
            {
                acc.users.push(hit.user);
            }
        }
    }

    let mut suspects: Vec<(String, SuspectAcc)> = by_ip
        .into_iter()
        .filter(|(_, acc)| acc.count >= threshold)
        .collect();
    suspects.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));

    let recent_logins = parse_recent_ssh_logins(content, 5);
    let blocked_ips = fetch_blocked_ips(!suspects.is_empty());

    let mut findings = Vec::new();
    let mut active_threats = 0usize;

    for (ip, acc) in suspects {
        let users_str = if acc.users.is_empty() {
            "unknown".to_string()
        } else {
            acc.users.join(", ")
        };
        let is_blocked = blocked_ips.contains(&ip);
        let protected = is_protected(&ip);

        let (severity, title, remediation, action) = if is_blocked {
            (
                Severity::Low,
                format!("已封禁暴力破解来源 IP: {ip}"),
                "该 IP 已在防火墙阻断规则中，如需恢复访问可点击解封。".to_string(),
                Some(RemediationAction {
                    action_type: "unblock_ip".to_string(),
                    target: ip.clone(),
                    label: "解除封禁".to_string(),
                }),
            )
        } else {
            active_threats += 1;
            let (rem, act) = if protected {
                (
                    "该地址属于本机网卡/回环/网关受保护白名单，系统已禁止自动封禁，请人工核查连接来源。"
                        .to_string(),
                    None,
                )
            } else {
                (
                    "立即通过防火墙封禁该暴力破解来源 IP，并核查是否已禁用弱口令登录。".to_string(),
                    Some(RemediationAction {
                        action_type: "block_ip".to_string(),
                        target: ip.clone(),
                        label: "一键封禁 IP".to_string(),
                    }),
                )
            };
            (
                Severity::Critical,
                format!("检测到 SSH 暴力破解来源 IP: {ip}（失败 {} 次）", acc.count),
                rem,
                act,
            )
        };

        let mut evidence = BTreeMap::new();
        evidence.insert("ip".to_string(), json!(ip));
        evidence.insert("attempts".to_string(), json!(acc.count));
        evidence.insert("threshold".to_string(), json!(threshold));
        evidence.insert("users".to_string(), json!(users_str));
        evidence.insert("blocked".to_string(), json!(is_blocked));
        evidence.insert("rule_name".to_string(), json!(acc.rule_name));
        evidence.insert("sample_log".to_string(), json!(acc.sample_log));

        findings.push(Finding {
            id: format!("ssh-{ip}"),
            rule_id: Some(acc.rule_id),
            severity,
            title,
            detail: format!(
                "来源 {ip} 在 {log_source} 中累计触发 {} 次认证失败（告警阈值 {threshold} 次），尝试账号：{users_str}",
                acc.count
            ),
            evidence,
            process_tree: None,
            remediation,
            action,
        });
    }

    let (status, risk_score_deduct, summary) = if active_threats > 0 {
        let deduct = ((active_threats as u32).saturating_mul(18)).min(30);
        (
            DetectorStatus::Critical,
            deduct,
            format!("发现 {active_threats} 个活跃 SSH 暴力破解源 IP，建议立即封禁"),
        )
    } else if !findings.is_empty() {
        (
            DetectorStatus::Ok,
            0,
            format!(
                "检测到 {} 个历史异常 IP，均已通过防火墙阻断",
                findings.len()
            ),
        )
    } else {
        (
            DetectorStatus::Ok,
            0,
            format!("未检测到超过阈值（{threshold} 次）的未封禁 SSH 暴力破解来源"),
        )
    };

    DetectorResult {
        detector: "abnormal_login".to_string(),
        title: "异常登录与 SSH 爆破检测".to_string(),
        status,
        risk_score_deduct,
        summary,
        engine: "hostlens-rs/native".to_string(),
        duration_ms: 0,
        checked_at: now_iso(),
        recent_logins,
        findings,
    }
}

#[cfg(target_os = "linux")]
fn resolve_auth_log_path() -> Option<PathBuf> {
    for candidate in ["/var/log/secure", "/var/log/auth.log"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

fn read_tail_lines(path: &Path, max_bytes: u64, max_lines: usize) -> String {
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    if len > max_bytes {
        let _ = file.seek(SeekFrom::End(-(max_bytes as i64)));
    }
    let mut buf = Vec::new();
    if file.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let text = String::from_utf8_lossy(&buf);
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() > max_lines {
        lines[lines.len() - max_lines..].join("\n")
    } else {
        text.into_owned()
    }
}

#[cfg(not(target_os = "linux"))]
fn query_blocked_ips_linux() -> HashSet<String> {
    HashSet::new()
}

#[cfg(target_os = "linux")]
fn query_blocked_ips_linux() -> HashSet<String> {
    use std::process::Command;

    let mut blocked = HashSet::new();

    if let Ok(out) = Command::new("firewall-cmd")
        .arg("--list-rich-rules")
        .output()
    {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for ip in parse_firewalld_blocked_ips(&stdout) {
                blocked.insert(ip);
            }
        }
    }

    if let Ok(out) = Command::new("iptables").args(["-S", "INPUT"]).output() {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for ip in parse_iptables_blocked_ips(&stdout) {
                blocked.insert(ip);
            }
        }
    }

    blocked
}

/// Parse blocked source IPv4 addresses from `firewall-cmd --list-rich-rules` output.
pub fn parse_firewalld_blocked_ips(output: &str) -> Vec<String> {
    let mut ips = Vec::new();
    for line in output.lines() {
        if !line.contains("drop") && !line.contains("reject") {
            continue;
        }
        if let Some(pos) = line.find("source address=\"") {
            let rest = &line[pos + 16..];
            if let Some(end) = rest.find('"') {
                let raw = rest[..end].split('/').next().unwrap_or("");
                if raw.parse::<std::net::Ipv4Addr>().is_ok() {
                    ips.push(raw.to_string());
                }
            }
        }
    }
    ips
}

/// Parse blocked source IPv4 addresses from `iptables -S INPUT` output.
pub fn parse_iptables_blocked_ips(output: &str) -> Vec<String> {
    let mut ips = Vec::new();
    for line in output.lines() {
        if !line.contains("-j DROP") && !line.contains("-j REJECT") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for pair in tokens.windows(2) {
            if pair[0] == "-s" {
                let raw = pair[1].split('/').next().unwrap_or("");
                if raw.parse::<std::net::Ipv4Addr>().is_ok() {
                    ips.push(raw.to_string());
                }
            }
        }
    }
    ips
}

// ============================================================================
// Detector 02: Backdoor Users, SSH Keys & Cron Persistence Detection
// ============================================================================

pub fn detect_backdoor_users(config: &HostLensConfig, rules: &RuleEngine) -> DetectorResult {
    let t0 = Instant::now();

    #[cfg(target_os = "linux")]
    let mut result = {
        let passwd_text = fs::read_to_string("/etc/passwd").unwrap_or_default();
        let shadow_text = fs::read_to_string("/etc/shadow").unwrap_or_default();
        let auth_keys_text = fs::read_to_string("/root/.ssh/authorized_keys").unwrap_or_default();
        let allowed_users = load_or_init_user_baseline(
            &config.data_dir,
            &config.protected_users,
            &passwd_text,
            &shadow_text,
        );
        let cron_files = read_linux_cron_files();

        analyze_backdoor_artifacts(
            &passwd_text,
            &shadow_text,
            &auth_keys_text,
            "/root/.ssh/authorized_keys",
            &cron_files,
            &allowed_users,
            rules,
        )
    };

    #[cfg(not(target_os = "linux"))]
    let mut result = {
        let _ = (config, rules);
        DetectorResult {
            detector: "backdoor_users".to_string(),
            title: "后门用户与特权账号检测".to_string(),
            status: DetectorStatus::Ok,
            risk_score_deduct: 0,
            summary: "账号体系、SSH 公钥与计划任务均符合基线，未发现后门特权账号".to_string(),
            engine: "hostlens-rs/native".to_string(),
            duration_ms: 0,
            checked_at: now_iso(),
            recent_logins: Vec::new(),
            findings: Vec::new(),
        }
    };

    result.duration_ms = t0.elapsed().as_millis() as u64;
    result
}

/// Pure backdoor user, SSH key, and cron persistence analyzer (unit-testable across platforms).
pub fn analyze_backdoor_artifacts(
    passwd_text: &str,
    shadow_text: &str,
    auth_keys_text: &str,
    auth_keys_path: &str,
    cron_files: &[(String, String)],
    allowed_login_users: &HashSet<String>,
    rules: &RuleEngine,
) -> DetectorResult {
    let passwd_entries = parse_passwd(passwd_text);
    let shadow_map = parse_shadow(shadow_text);

    let mut findings = Vec::new();
    let mut deduct = 0u32;

    // 1. Non-root UID=0 accounts
    for entry in &passwd_entries {
        if entry.uid == 0 && entry.username != "root" {
            deduct = deduct.saturating_add(25);
            let mut ev = BTreeMap::new();
            ev.insert("user".to_string(), json!(entry.username));
            ev.insert("uid".to_string(), json!(0));
            ev.insert("gid".to_string(), json!(entry.gid));
            ev.insert("home".to_string(), json!(entry.home));
            ev.insert("shell".to_string(), json!(entry.shell));

            findings.push(Finding {
                id: format!("uid0-{}", entry.username),
                rule_id: Some("backdoor-uid0-account".to_string()),
                severity: Severity::Critical,
                title: format!("发现非 root 特权后门账号: {} (UID=0)", entry.username),
                detail: format!(
                    "账号 {} 拥有与 root 等价的 UID=0 最高权限，登录 Shell 为 {}",
                    entry.username, entry.shell
                ),
                evidence: ev,
                process_tree: None,
                remediation: "立即锁定或删除该 UID=0 非法账号并排查其创建来源。".to_string(),
                action: Some(RemediationAction {
                    action_type: "remove_backdoor_user".to_string(),
                    target: entry.username.clone(),
                    label: "清除/锁定后门账号".to_string(),
                }),
            });
        }
    }

    // 2. Empty password entries in /etc/shadow
    let mut shadow_users: Vec<(&String, &String)> = shadow_map.iter().collect();
    shadow_users.sort_by_key(|(u, _)| *u);
    for (uname, pass_hash) in shadow_users {
        if pass_hash.is_empty() {
            deduct = deduct.saturating_add(20);
            let mut ev = BTreeMap::new();
            ev.insert("user".to_string(), json!(uname));
            ev.insert("shadow_field".to_string(), json!("<empty>"));

            findings.push(Finding {
                id: format!("emptypass-{uname}"),
                rule_id: Some("backdoor-empty-password".to_string()),
                severity: Severity::Critical,
                title: format!("发现空口令高危账号: {uname}"),
                detail: format!(
                    "账号 {uname} 在 /etc/shadow 中密码字段为空，存在无密码直接登录风险"
                ),
                evidence: ev,
                process_tree: None,
                remediation: "立即为该账号设置强口令或执行账号锁定。".to_string(),
                action: Some(RemediationAction {
                    action_type: "lock_user".to_string(),
                    target: uname.clone(),
                    label: "锁定账号".to_string(),
                }),
            });
        }
    }

    // 3. Unauthorized interactive accounts outside baseline/protected set
    for entry in &passwd_entries {
        if entry.uid == 0 && entry.username != "root" {
            continue;
        }
        if !is_interactive_login_shell(&entry.shell) {
            continue;
        }
        let is_demo = entry.username.starts_with("hostlens_demo_");
        if !is_demo && allowed_login_users.contains(&entry.username) {
            continue;
        }
        if let Some(hash) = shadow_map.get(&entry.username) {
            if hash.starts_with('!') || hash.starts_with('*') {
                continue;
            }
        }
        deduct = deduct.saturating_add(15);
        let mut ev = BTreeMap::new();
        ev.insert("user".to_string(), json!(entry.username));
        ev.insert("uid".to_string(), json!(entry.uid));
        ev.insert("home".to_string(), json!(entry.home));
        ev.insert("shell".to_string(), json!(entry.shell));

        findings.push(Finding {
            id: format!("newuser-{}", entry.username),
            rule_id: Some("backdoor-unauthorized-account".to_string()),
            severity: Severity::High,
            title: format!(
                "发现基线外可登录账号: {} (UID={})",
                entry.username, entry.uid
            ),
            detail: format!(
                "账号 {} 不在受保护合法登录基线内，且具备交互式 Shell ({})",
                entry.username, entry.shell
            ),
            evidence: ev,
            process_tree: None,
            remediation: "确认是否为未授权创建的后门账号，如非业务所需请立即锁定或移除。"
                .to_string(),
            action: Some(RemediationAction {
                action_type: "remove_backdoor_user".to_string(),
                target: entry.username.clone(),
                label: "锁定/移除账号".to_string(),
            }),
        });
    }

    // 4. Suspicious SSH authorized keys (YAML rule driven)
    for (idx, line) in auth_keys_text.lines().enumerate() {
        let hits = rules.match_ssh_key(line);
        if let Some(hit) = hits.first() {
            deduct = deduct.saturating_add(15);
            let comment = line
                .split_whitespace()
                .nth(2)
                .unwrap_or("unknown")
                .to_string();
            let mut ev = BTreeMap::new();
            ev.insert("file".to_string(), json!(auth_keys_path));
            ev.insert("key_comment".to_string(), json!(comment));
            ev.insert("line".to_string(), json!(idx + 1));
            ev.insert("rule_name".to_string(), json!(hit.rule_name));

            findings.push(Finding {
                id: format!("sshkey-{}-{}", idx + 1, sanitize_id(&comment)),
                rule_id: Some(hit.rule_id.clone()),
                severity: hit.severity,
                title: "检测到可疑 root SSH 免密公钥".to_string(),
                detail: format!(
                    "在 {auth_keys_path} 第 {} 行发现异常公钥（备注：{comment}），命中规则「{}」",
                    idx + 1,
                    hit.rule_name
                ),
                evidence: ev,
                process_tree: None,
                remediation: "立即从 /root/.ssh/authorized_keys 清除未授权公钥并检查 600 权限。"
                    .to_string(),
                action: Some(RemediationAction {
                    action_type: "clean_backdoor_sshkey".to_string(),
                    target: comment,
                    label: "清除可疑公钥".to_string(),
                }),
            });
        }
    }

    // 5. Malicious cron persistence (YAML rule driven, 0 false positives on benign jobs)
    let mut cron_hits_count = 0usize;
    for (cron_path, content) in cron_files {
        for (line_idx, line) in content.lines().enumerate() {
            if cron_hits_count >= 10 {
                break;
            }
            let hits = rules.match_cron_line(line);
            if let Some(hit) = hits.first() {
                cron_hits_count += 1;
                deduct = deduct.saturating_add(15);
                let mut ev = BTreeMap::new();
                ev.insert("file".to_string(), json!(cron_path));
                ev.insert("line".to_string(), json!(line_idx + 1));
                ev.insert("rule".to_string(), json!(line.trim()));
                ev.insert("rule_name".to_string(), json!(hit.rule_name));
                ev.insert("matched_pattern".to_string(), json!(hit.matched_text));

                findings.push(Finding {
                    id: format!("cron-{}-{}", stable_short_hash(cron_path), line_idx + 1),
                    rule_id: Some(hit.rule_id.clone()),
                    severity: hit.severity,
                    title: format!("检测到可疑计划任务持久化后门: {cron_path}"),
                    detail: format!(
                        "计划任务文件 {cron_path} 第 {} 行命中规则「{}」：{}",
                        line_idx + 1,
                        hit.rule_name,
                        line.trim()
                    ),
                    evidence: ev,
                    process_tree: None,
                    remediation: "核查该 cron 条目来源，如非业务必需请立即清理对应计划任务。"
                        .to_string(),
                    action: None,
                });
            }
        }
    }

    let capped_deduct = deduct.min(30);
    let (status, summary) = if findings.is_empty() {
        (
            DetectorStatus::Ok,
            "账号体系、SSH 公钥与计划任务均符合基线，未发现后门特权账号".to_string(),
        )
    } else {
        (
            DetectorStatus::Critical,
            format!(
                "发现 {} 项后门账号/SSH 公钥或计划任务持久化风险，需立即处置",
                findings.len()
            ),
        )
    };

    DetectorResult {
        detector: "backdoor_users".to_string(),
        title: "后门用户与特权账号检测".to_string(),
        status,
        risk_score_deduct: capped_deduct,
        summary,
        engine: "hostlens-rs/native".to_string(),
        duration_ms: 0,
        checked_at: now_iso(),
        recent_logins: Vec::new(),
        findings,
    }
}

#[cfg(target_os = "linux")]
fn load_or_init_user_baseline(
    data_dir: &str,
    protected_users: &[String],
    passwd_text: &str,
    shadow_text: &str,
) -> HashSet<String> {
    let mut allowed: HashSet<String> = protected_users
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    allowed.insert("root".to_string());

    let baseline_path = Path::new(data_dir).join(USERS_BASELINE_FILENAME);
    if let Ok(text) = fs::read_to_string(&baseline_path) {
        for line in text.lines() {
            let u = line.trim();
            if !u.is_empty() && !u.starts_with('#') && !u.starts_with("hostlens_demo_") {
                allowed.insert(u.to_string());
            }
        }
        return allowed;
    }

    // First-run capture of pre-existing legitimate interactive accounts (never baseline UID=0 non-root, empty-pass, or demo accounts).
    let shadow_map = parse_shadow(shadow_text);
    let mut captured = Vec::new();
    for entry in parse_passwd(passwd_text) {
        if entry.uid == 0 && entry.username != "root" {
            continue;
        }
        if entry.username.starts_with("hostlens_demo_") {
            continue;
        }
        if !is_interactive_login_shell(&entry.shell) {
            continue;
        }
        if let Some(hash) = shadow_map.get(&entry.username) {
            if hash.is_empty() || hash.starts_with('!') || hash.starts_with('*') {
                continue;
            }
        }
        allowed.insert(entry.username.clone());
        captured.push(entry.username);
    }

    captured.sort();
    captured.dedup();
    if fs::create_dir_all(data_dir).is_ok() {
        let _ = fs::write(&baseline_path, format!("{}\n", captured.join("\n")));
    }

    allowed
}

#[cfg(target_os = "linux")]
fn read_linux_cron_files() -> Vec<(String, String)> {
    let mut files = Vec::new();
    if let Ok(content) = fs::read_to_string("/etc/crontab") {
        files.push(("/etc/crontab".to_string(), content));
    }

    for dir in ["/etc/cron.d", "/var/spool/cron", "/var/spool/cron/crontabs"] {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if let Ok(content) = fs::read_to_string(&path) {
                files.push((path.display().to_string(), content));
            }
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

// ============================================================================
// Detector 03: Reverse Shell & Process Attack Chain Detection
// ============================================================================

pub fn detect_reverse_shell(config: &HostLensConfig, rules: &RuleEngine) -> DetectorResult {
    let t0 = Instant::now();

    #[cfg(target_os = "linux")]
    let mut result = detect_reverse_shell_linux(rules);

    #[cfg(not(target_os = "linux"))]
    let mut result = {
        let _ = (config, rules);
        DetectorResult {
            detector: "reverse_shell".to_string(),
            title: "反弹 Shell 与进程攻击链检测".to_string(),
            status: DetectorStatus::Ok,
            risk_score_deduct: 0,
            summary: "未检测到交互式 Shell 网络套接字重定向或反弹 Shell 特征进程".to_string(),
            engine: "hostlens-rs/native".to_string(),
            duration_ms: 0,
            checked_at: now_iso(),
            recent_logins: Vec::new(),
            findings: Vec::new(),
        }
    };

    let _ = config;
    result.duration_ms = t0.elapsed().as_millis() as u64;
    result
}

#[cfg(target_os = "linux")]
fn detect_reverse_shell_linux(rules: &RuleEngine) -> DetectorResult {
    let self_pid = std::process::id();

    // 1. Build active INET socket inode lookup table (ESTABLISHED=0x01, SYN_SENT=0x02) from /proc/net/tcp{,6}
    let mut active_inet: HashMap<u64, ProcNetSocket> = HashMap::new();
    for (path, proto, is_ipv6) in [
        ("/proc/net/tcp", "tcp", false),
        ("/proc/net/tcp6", "tcp6", true),
    ] {
        if let Ok(content) = fs::read_to_string(path) {
            for sock in parse_proc_net_table(&content, proto, is_ipv6) {
                if (sock.state == 0x01 || sock.state == 0x02) && sock.inode > 0 {
                    active_inet.insert(sock.inode, sock);
                }
            }
        }
    }

    let passwd_text = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let uid_map = build_uid_map(&passwd_text);

    let mut findings = Vec::new();
    let mut deduct = 0u32;

    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return ok_reverse_shell_result();
    };

    for entry in proc_entries.flatten() {
        let fname = entry.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid == self_pid || pid <= 2 {
            continue;
        }

        let Some(cmdline) = read_proc_cmdline_linux(pid) else {
            continue;
        };
        let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        // Avoid flagging HostLens itself
        if comm == "hostlens" {
            continue;
        }

        let cmd_matches = rules.match_reverse_shell(&cmdline);
        let is_shell = rules.is_interactive_shell(&comm);

        if cmd_matches.is_empty() && (!is_shell || active_inet.is_empty()) {
            continue;
        }

        // Check fd/{0,1,2} strictly against active TCP/TCP6 INET inodes (0 UNIX socket false positives!)
        let mut fd_inet_hits: Vec<(u8, u64, &ProcNetSocket)> = Vec::new();
        for fd_num in [0u8, 1u8, 2u8] {
            if let Ok(link) = fs::read_link(format!("/proc/{pid}/fd/{fd_num}")) {
                if let Some(inode) = parse_socket_inode_link(&link.to_string_lossy()) {
                    if let Some(sock) = active_inet.get(&inode) {
                        fd_inet_hits.push((fd_num, inode, sock));
                    }
                }
            }
        }

        let has_fd0 = fd_inet_hits.iter().any(|(fd, _, _)| *fd == 0);
        let has_fd1 = fd_inet_hits.iter().any(|(fd, _, _)| *fd == 1);
        let inet_stdio_redirect = is_shell && has_fd0 && has_fd1;

        if cmd_matches.is_empty() && !inet_stdio_redirect {
            continue;
        }

        // If matched by cmdline but stdio wasn't directly linked, scan remaining fds for socket evidence
        let primary_sock: Option<(u64, &ProcNetSocket)> = fd_inet_hits
            .first()
            .map(|(_, inode, sock)| (*inode, *sock))
            .or_else(|| {
                let fds = fs::read_dir(format!("/proc/{pid}/fd")).ok()?;
                for fd in fds.flatten() {
                    if let Ok(link) = fs::read_link(fd.path()) {
                        if let Some(inode) = parse_socket_inode_link(&link.to_string_lossy()) {
                            if let Some(sock) = active_inet.get(&inode) {
                                return Some((inode, sock));
                            }
                        }
                    }
                }
                None
            });

        let fd_redirect_desc = fd_inet_hits
            .iter()
            .map(|(fd, inode, _)| format!("fd{fd}->socket:[{inode}]"))
            .collect::<Vec<_>>()
            .join(" ");

        let matched_rule = cmd_matches.first();
        let reason = match (matched_rule, inet_stdio_redirect) {
            (Some(rule), true) => format!(
                "命令行命中规则「{}」且标准输入输出重定向至活跃 INET 套接字 ({})",
                rule.rule_name, fd_redirect_desc
            ),
            (Some(rule), false) => format!("命令行命中反弹 Shell 规则「{}」", rule.rule_name),
            (None, true) => format!(
                "交互式解释器 {} 的 stdin/stdout 重定向至活跃 INET 网络套接字 ({})",
                comm, fd_redirect_desc
            ),
            (None, false) => continue,
        };

        let stat_ppid = fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| parse_proc_pid_stat(&s))
            .map(|st| st.ppid)
            .unwrap_or(0);
        let status_text = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let user = parse_proc_status_uid(&status_text)
            .map(|uid| {
                uid_map
                    .get(&uid)
                    .cloned()
                    .unwrap_or_else(|| format!("uid:{uid}"))
            })
            .unwrap_or_else(|| "unknown".to_string());
        let exe = fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        let process_tree = read_process_tree_linux(pid, &uid_map);

        let mut ev = BTreeMap::new();
        ev.insert("pid".to_string(), json!(pid));
        ev.insert("ppid".to_string(), json!(stat_ppid));
        ev.insert("user".to_string(), json!(user));
        ev.insert("comm".to_string(), json!(comm));
        ev.insert("exe".to_string(), json!(exe));
        ev.insert("cmdline".to_string(), json!(cmdline));
        ev.insert("reason".to_string(), json!(reason));

        let socket_summary = if let Some((inode, sock)) = primary_sock {
            let local_s = sock.local_addr_string();
            let remote_s = sock.remote_addr_string();
            let summary = format!(
                "{} {} {} -> {}",
                sock.proto,
                sock.state_name(),
                local_s,
                remote_s
            );
            ev.insert("socket".to_string(), json!(summary));
            ev.insert("inode".to_string(), json!(inode));
            ev.insert("local_addr".to_string(), json!(local_s));
            ev.insert("remote_addr".to_string(), json!(remote_s));
            summary
        } else {
            let summary = "未捕获活跃外部套接字（可能通过父进程继承或刚断开）".to_string();
            ev.insert("socket".to_string(), json!(summary));
            summary
        };

        if !fd_redirect_desc.is_empty() {
            ev.insert("fd_redirect".to_string(), json!(fd_redirect_desc));
        }
        if let Some(rule) = matched_rule {
            ev.insert("rule_name".to_string(), json!(rule.rule_name));
            ev.insert("matched_pattern".to_string(), json!(rule.matched_text));
        }

        deduct = deduct.saturating_add(25);
        findings.push(Finding {
            id: format!("revshell-{pid}"),
            rule_id: Some(
                matched_rule
                    .map(|r| r.rule_id.clone())
                    .unwrap_or_else(|| "revshell-inet-fd-redirect".to_string()),
            ),
            severity: Severity::Critical,
            title: format!("检测到疑似反弹 Shell 活动 (PID {pid} / {comm})"),
            detail: format!("{reason}；外连状态：{socket_summary}"),
            evidence: ev,
            process_tree: Some(process_tree),
            remediation: "立即终止该异常进程，并沿进程攻击链核查父进程入侵入口与外连目标。"
                .to_string(),
            action: Some(RemediationAction {
                action_type: "kill_process".to_string(),
                target: pid.to_string(),
                label: "一键查杀进程".to_string(),
            }),
        });
    }

    findings.sort_by_key(|f| f.id.clone());
    let capped_deduct = deduct.min(35);
    if findings.is_empty() {
        ok_reverse_shell_result()
    } else {
        DetectorResult {
            detector: "reverse_shell".to_string(),
            title: "反弹 Shell 与进程攻击链检测".to_string(),
            status: DetectorStatus::Critical,
            risk_score_deduct: capped_deduct,
            summary: format!(
                "捕获 {} 个疑似反弹 Shell 活动进程，已生成完整进程攻击溯源树",
                findings.len()
            ),
            engine: "hostlens-rs/native".to_string(),
            duration_ms: 0,
            checked_at: now_iso(),
            recent_logins: Vec::new(),
            findings,
        }
    }
}

#[cfg(target_os = "linux")]
fn ok_reverse_shell_result() -> DetectorResult {
    DetectorResult {
        detector: "reverse_shell".to_string(),
        title: "反弹 Shell 与进程攻击链检测".to_string(),
        status: DetectorStatus::Ok,
        risk_score_deduct: 0,
        summary: "未检测到交互式 Shell 网络套接字重定向或反弹 Shell 特征进程".to_string(),
        engine: "hostlens-rs/native".to_string(),
        duration_ms: 0,
        checked_at: now_iso(),
        recent_logins: Vec::new(),
        findings: Vec::new(),
    }
}

// ============================================================================
// Detector 04: Local Privilege Escalation (SUID Baseline + sudoers.d)
// ============================================================================

pub fn detect_privilege_escalation(config: &HostLensConfig, rules: &RuleEngine) -> DetectorResult {
    let t0 = Instant::now();

    #[cfg(target_os = "linux")]
    let mut result = detect_privilege_escalation_linux(config, rules);

    #[cfg(not(target_os = "linux"))]
    let mut result = {
        let _ = (config, rules);
        DetectorResult {
            detector: "privilege_escalation".to_string(),
            title: "本地提权风险检测（SUID / sudoers）".to_string(),
            status: DetectorStatus::Ok,
            risk_score_deduct: 0,
            summary: "SUID 特权文件与 sudoers 配置均符合安全基线，未发现异常提权面".to_string(),
            engine: "hostlens-rs/native".to_string(),
            duration_ms: 0,
            checked_at: now_iso(),
            recent_logins: Vec::new(),
            findings: Vec::new(),
        }
    };

    result.duration_ms = t0.elapsed().as_millis() as u64;
    result
}

/// Pure sudoers scanner helper (unit-testable across platforms).
pub fn analyze_sudoers_files(
    sudoers_files: &[(String, String)],
    rules: &RuleEngine,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (file_path, content) in sudoers_files {
        for (line_idx, line) in content.lines().enumerate() {
            let hits = rules.match_sudoers_line(line);
            if let Some(hit) = hits.first() {
                let is_demo = Path::new(file_path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|n| n.starts_with("hostlens_demo_"))
                    .unwrap_or(false);

                let action = if is_demo {
                    Some(RemediationAction {
                        action_type: "remove_demo_sudoers".to_string(),
                        target: file_path.clone(),
                        label: "清除高危 sudoers 规则".to_string(),
                    })
                } else {
                    None
                };

                let mut ev = BTreeMap::new();
                ev.insert("file".to_string(), json!(file_path));
                ev.insert("line".to_string(), json!(line_idx + 1));
                ev.insert("rule".to_string(), json!(line.trim()));
                ev.insert("rule_name".to_string(), json!(hit.rule_name));

                findings.push(Finding {
                    id: format!("sudoers-{}", stable_short_hash(file_path)),
                    rule_id: Some(hit.rule_id.clone()),
                    severity: hit.severity,
                    title: format!("检测到无密码高危 sudoers 提权配置: {file_path}"),
                    detail: format!(
                        "规则文件 {file_path} 第 {} 行命中规则「{}」：{}",
                        line_idx + 1,
                        hit.rule_name,
                        line.trim()
                    ),
                    evidence: ev,
                    process_tree: None,
                    remediation: "收紧 sudoers 授权范围，移除不必要的 NOPASSWD 免密全权限配置。"
                        .to_string(),
                    action,
                });
                break; // One finding per sudoers.d file
            }
        }
    }
    findings
}

#[cfg(target_os = "linux")]
fn detect_privilege_escalation_linux(
    config: &HostLensConfig,
    rules: &RuleEngine,
) -> DetectorResult {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let baseline_path = Path::new(&config.data_dir).join(SUID_BASELINE_FILENAME);
    let system_dirs = ["/usr/bin", "/usr/sbin", "/bin", "/sbin"];

    let baseline_set: HashSet<String> = if let Ok(text) = fs::read_to_string(&baseline_path) {
        text.lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    } else {
        let initial = scan_suid_paths_linux(&system_dirs, 1);
        let mut lines: Vec<String> = initial.into_iter().collect();
        lines.sort();
        if fs::create_dir_all(&config.data_dir).is_ok() {
            let _ = fs::write(&baseline_path, format!("{}\n", lines.join("\n")));
        }
        lines.into_iter().collect()
    };

    // Canonical baseline paths too (handles /bin -> /usr/bin symlinks on CentOS/RHEL)
    let mut baseline_canon: HashSet<String> = baseline_set.clone();
    for p in &baseline_set {
        if let Ok(canon) = fs::canonicalize(p) {
            baseline_canon.insert(canon.display().to_string());
        }
    }

    let passwd_text = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let uid_map = build_uid_map(&passwd_text);
    let gid_map = parse_group_gid_map(&fs::read_to_string("/etc/group").unwrap_or_default());

    let mut current_suid = scan_suid_paths_linux(&system_dirs, 1);
    let extra_dirs = ["/tmp", "/var/tmp", config.sandbox_dir.as_str()];
    for p in scan_suid_paths_linux(&extra_dirs, 2) {
        current_suid.insert(p);
    }

    let mut findings = Vec::new();
    let mut deduct = 0u32;

    let mut sorted_suid: Vec<String> = current_suid.into_iter().collect();
    sorted_suid.sort();

    for filepath in sorted_suid {
        let canon_str = fs::canonicalize(&filepath)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| filepath.clone());
        if baseline_canon.contains(&filepath) || baseline_canon.contains(&canon_str) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&filepath) else {
            continue;
        };
        let mode = meta.permissions().mode();
        let perms = format!("{} ({:o})", format_unix_mode(mode), mode & 0o7777);
        let user = uid_map
            .get(&meta.uid())
            .cloned()
            .unwrap_or_else(|| meta.uid().to_string());
        let group = gid_map
            .get(&meta.gid())
            .cloned()
            .unwrap_or_else(|| meta.gid().to_string());
        let owner = format!("{user}:{group}");
        let mtime = format_mtime(&meta);

        deduct = deduct.saturating_add(20);
        let mut ev = BTreeMap::new();
        ev.insert("path".to_string(), json!(filepath));
        ev.insert("permissions".to_string(), json!(perms));
        ev.insert("owner".to_string(), json!(owner));
        ev.insert("mtime".to_string(), json!(mtime));

        findings.push(Finding {
            id: format!("suid-{}", stable_short_hash(&filepath)),
            rule_id: Some("privesc-abnormal-suid".to_string()),
            severity: Severity::Critical,
            title: format!("发现基线外异常 SUID/SGID 文件: {filepath}"),
            detail: format!(
                "文件 {filepath} 具备特权位 {perms}（属主 {owner}），不在系统初始 SUID 安全基线内"
            ),
            evidence: ev,
            process_tree: None,
            remediation: "非系统必需二进制具备 SUID 位可能被用于本地提权，建议立即剥离 SUID 权限。"
                .to_string(),
            action: Some(RemediationAction {
                action_type: "strip_suid".to_string(),
                target: filepath,
                label: "一键剥离 SUID".to_string(),
            }),
        });
    }

    // 2. Scan /etc/sudoers.d/*
    let mut sudoers_files = Vec::new();
    if let Ok(entries) = fs::read_dir("/etc/sudoers.d") {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Ok(content) = fs::read_to_string(&p) {
                    sudoers_files.push((p.display().to_string(), content));
                }
            }
        }
    }
    sudoers_files.sort_by(|a, b| a.0.cmp(&b.0));

    let sudo_findings = analyze_sudoers_files(&sudoers_files, rules);
    deduct = deduct.saturating_add((sudo_findings.len() as u32).saturating_mul(15));
    findings.extend(sudo_findings);

    let capped_deduct = deduct.min(30);
    let (status, summary) = if findings.is_empty() {
        (
            DetectorStatus::Ok,
            "SUID 特权文件与 sudoers 配置均符合安全基线，未发现异常提权面".to_string(),
        )
    } else {
        (
            DetectorStatus::Critical,
            format!(
                "检测到 {} 项本地提权风险（异常 SUID / 高危 sudoers），建议立即收敛权限",
                findings.len()
            ),
        )
    };

    DetectorResult {
        detector: "privilege_escalation".to_string(),
        title: "本地提权风险检测（SUID / sudoers）".to_string(),
        status,
        risk_score_deduct: capped_deduct,
        summary,
        engine: "hostlens-rs/native".to_string(),
        duration_ms: 0,
        checked_at: now_iso(),
        recent_logins: Vec::new(),
        findings,
    }
}

#[cfg(target_os = "linux")]
fn scan_suid_paths_linux(dirs: &[&str], max_depth: usize) -> HashSet<String> {
    use std::os::unix::fs::PermissionsExt;

    let mut found = HashSet::new();
    let mut visited_dirs = HashSet::new();

    for dir in dirs {
        let root = Path::new(dir);
        let Ok(canon) = fs::canonicalize(root) else {
            continue;
        };
        if !visited_dirs.insert(canon) {
            continue;
        }
        walk_suid_dir(root, 0, max_depth, &mut found);
    }

    fn walk_suid_dir(dir: &Path, depth: usize, max_depth: usize, found: &mut HashSet<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let ftype = meta.file_type();
            if ftype.is_symlink() {
                continue;
            }
            if ftype.is_file() {
                let mode = meta.permissions().mode();
                if (mode & 0o6000) != 0 {
                    found.insert(path.display().to_string());
                }
            } else if ftype.is_dir() && depth + 1 < max_depth {
                walk_suid_dir(&path, depth + 1, max_depth, found);
            }
        }
    }

    found
}

#[cfg(target_os = "linux")]
fn parse_group_gid_map(content: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 {
            if let Ok(gid) = parts[2].parse::<u32>() {
                map.entry(gid).or_insert_with(|| parts[0].to_string());
            }
        }
    }
    map
}

#[cfg(target_os = "linux")]
fn format_unix_mode(mode: u32) -> String {
    let mut s = String::with_capacity(10);
    s.push('-');
    s.push(if mode & 0o400 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o200 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o100 != 0, mode & 0o4000 != 0) {
        (true, true) => 's',
        (false, true) => 'S',
        (true, false) => 'x',
        (false, false) => '-',
    });
    s.push(if mode & 0o040 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o020 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o010 != 0, mode & 0o2000 != 0) {
        (true, true) => 's',
        (false, true) => 'S',
        (true, false) => 'x',
        (false, false) => '-',
    });
    s.push(if mode & 0o004 != 0 { 'r' } else { '-' });
    s.push(if mode & 0o002 != 0 { 'w' } else { '-' });
    s.push(match (mode & 0o001 != 0, mode & 0o1000 != 0) {
        (true, true) => 't',
        (false, true) => 'T',
        (true, false) => 'x',
        (false, false) => '-',
    });
    s
}

// ============================================================================
// Detector 05: Malicious / Deleted / Masqueraded Processes Detection
// ============================================================================

pub fn detect_malicious_processes(config: &HostLensConfig, rules: &RuleEngine) -> DetectorResult {
    let t0 = Instant::now();

    #[cfg(target_os = "linux")]
    let mut result = detect_malicious_processes_linux(config, rules);

    #[cfg(not(target_os = "linux"))]
    let mut result = {
        let _ = (config, rules);
        DetectorResult {
            detector: "malicious_processes".to_string(),
            title: "异常与伪装进程检测".to_string(),
            status: DetectorStatus::Ok,
            risk_score_deduct: 0,
            summary: "用户态进程运行正常，未检测到已删文件驻留或伪装异常进程".to_string(),
            engine: "hostlens-rs/native".to_string(),
            duration_ms: 0,
            checked_at: now_iso(),
            recent_logins: Vec::new(),
            findings: Vec::new(),
        }
    };

    result.duration_ms = t0.elapsed().as_millis() as u64;
    result
}

/// Pure classifier evaluating a single process's `(exe, cmdline)` against YAML rules and sandbox rules.
pub fn classify_suspicious_process(
    exe: &str,
    cmdline: &str,
    sandbox_dir: &str,
    rules: &RuleEngine,
) -> Option<(Severity, String, String, Option<String>)> {
    let sandbox_prefix = if sandbox_dir.ends_with('/') {
        sandbox_dir.to_string()
    } else {
        format!("{sandbox_dir}/")
    };

    // 1. Deleted executable still resident in memory from high-risk or user/sandbox directories
    if exe.ends_with(" (deleted)") {
        let is_risky_origin = rules.is_high_risk_temp_path(exe)
            || exe.starts_with("/root/")
            || exe.starts_with("/home/")
            || exe.starts_with(&sandbox_prefix);
        if is_risky_origin {
            return Some((
                Severity::Critical,
                "proc-deleted-binary".to_string(),
                format!("可执行文件已被删除但进程仍在内存驻留 ({exe})"),
                Some("已删文件内存驻留检测".to_string()),
            ));
        }
    }

    // 2. Executed directly from high-risk temporary or sandbox directory
    if !exe.is_empty() && (rules.is_high_risk_temp_path(exe) || exe.starts_with(&sandbox_prefix)) {
        return Some((
            Severity::High,
            "proc-temp-dir-exec".to_string(),
            format!("进程从高危临时或隔离目录直接启动执行 ({exe})"),
            Some("临时目录可执行程序检测".to_string()),
        ));
    }

    // 3. YAML malicious/masqueraded process rules (masquerade requires valid user-space exe)
    for hit in rules.match_malicious_process(cmdline) {
        if hit.rule_id == "proc-kernel-masquerade" && exe.is_empty() {
            continue;
        }
        return Some((
            hit.severity,
            hit.rule_id,
            format!("命中异常进程规则「{}」", hit.rule_name),
            Some(hit.rule_name),
        ));
    }

    None
}

#[cfg(target_os = "linux")]
fn detect_malicious_processes_linux(config: &HostLensConfig, rules: &RuleEngine) -> DetectorResult {
    let self_pid = std::process::id();
    let passwd_text = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let uid_map = build_uid_map(&passwd_text);

    let mut findings = Vec::new();
    let mut deduct = 0u32;

    let Ok(entries) = fs::read_dir("/proc") else {
        return ok_malicious_proc_result();
    };

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if pid == self_pid || pid <= 2 {
            continue;
        }

        let exe = fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let Some(cmdline) = read_proc_cmdline_linux(pid) else {
            continue;
        };
        let comm = fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        if comm == "hostlens" {
            continue;
        }

        let Some((severity, rule_id, reason, rule_name)) =
            classify_suspicious_process(&exe, &cmdline, &config.sandbox_dir, rules)
        else {
            continue;
        };

        let stat_ppid = fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| parse_proc_pid_stat(&s))
            .map(|st| st.ppid)
            .unwrap_or(0);
        let status_text = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let user = parse_proc_status_uid(&status_text)
            .map(|uid| {
                uid_map
                    .get(&uid)
                    .cloned()
                    .unwrap_or_else(|| format!("uid:{uid}"))
            })
            .unwrap_or_else(|| "unknown".to_string());

        let process_tree = read_process_tree_linux(pid, &uid_map);

        let mut ev = BTreeMap::new();
        ev.insert("pid".to_string(), json!(pid));
        ev.insert("ppid".to_string(), json!(stat_ppid));
        ev.insert("user".to_string(), json!(user));
        ev.insert("comm".to_string(), json!(comm));
        ev.insert("exe".to_string(), json!(exe));
        ev.insert("cmdline".to_string(), json!(cmdline));
        ev.insert("reason".to_string(), json!(reason));
        if let Some(rn) = rule_name {
            ev.insert("rule_name".to_string(), json!(rn));
        }

        deduct = deduct.saturating_add(18);
        findings.push(Finding {
            id: format!("malproc-{pid}"),
            rule_id: Some(rule_id),
            severity,
            title: format!("检测到可疑异常进程 (PID {pid} / {comm})"),
            detail: format!("{reason}；完整命令行：{cmdline}"),
            evidence: ev,
            process_tree: Some(process_tree),
            remediation: "核查该进程启动来源与父子进程链，确认恶意后立即终止驻留进程。".to_string(),
            action: Some(RemediationAction {
                action_type: "kill_process".to_string(),
                target: pid.to_string(),
                label: "一键终止进程".to_string(),
            }),
        });
    }

    findings.sort_by_key(|f| f.id.clone());
    let capped_deduct = deduct.min(30);
    if findings.is_empty() {
        ok_malicious_proc_result()
    } else {
        DetectorResult {
            detector: "malicious_processes".to_string(),
            title: "异常与伪装进程检测".to_string(),
            status: DetectorStatus::Critical,
            risk_score_deduct: capped_deduct,
            summary: format!(
                "检测到 {} 个异常/伪装驻留进程，已回溯完整父子进程链路",
                findings.len()
            ),
            engine: "hostlens-rs/native".to_string(),
            duration_ms: 0,
            checked_at: now_iso(),
            recent_logins: Vec::new(),
            findings,
        }
    }
}

#[cfg(target_os = "linux")]
fn ok_malicious_proc_result() -> DetectorResult {
    DetectorResult {
        detector: "malicious_processes".to_string(),
        title: "异常与伪装进程检测".to_string(),
        status: DetectorStatus::Ok,
        risk_score_deduct: 0,
        summary: "用户态进程运行正常，未检测到已删文件驻留或伪装异常进程".to_string(),
        engine: "hostlens-rs/native".to_string(),
        duration_ms: 0,
        checked_at: now_iso(),
        recent_logins: Vec::new(),
        findings: Vec::new(),
    }
}

// ============================================================================
// Detector 06: File Integrity Monitoring (Pure Rust SHA-256 Baseline)
// ============================================================================

pub fn detect_file_integrity(config: &HostLensConfig) -> DetectorResult {
    let t0 = Instant::now();
    let _ = ensure_sandbox_config(&config.data_dir, &config.sandbox_dir);
    let sandbox_conf = sandbox_conf_path(&config.sandbox_dir);

    let baseline_file = fim_baseline_path(&config.data_dir);
    let baseline = if baseline_file.exists() {
        load_fim_baseline(&config.data_dir).unwrap_or_default()
    } else {
        init_fim_baseline(&config.data_dir, &config.sandbox_dir, &config.fim_paths)
            .unwrap_or_default()
    };

    let mut findings = Vec::new();
    let mut deduct = 0u32;
    let total_files = baseline.len();

    for (idx, entry) in baseline.iter().enumerate() {
        let is_sandbox_conf = entry.path == sandbox_conf;
        let path_str = entry.path.display().to_string();

        if !entry.path.is_file() {
            deduct = deduct.saturating_add(20);
            let mut ev = BTreeMap::new();
            ev.insert("path".to_string(), json!(path_str));
            ev.insert("expected_hash".to_string(), json!(entry.sha256));
            ev.insert("actual_hash".to_string(), json!("<missing>"));
            ev.insert("reason".to_string(), json!("受控基线文件被删除或丢失"));

            let action = if is_sandbox_conf {
                Some(RemediationAction {
                    action_type: "restore_file".to_string(),
                    target: path_str.clone(),
                    label: "从基线备份恢复".to_string(),
                })
            } else {
                None
            };

            findings.push(Finding {
                id: format!("fim-missing-{}", idx + 1),
                rule_id: Some("fim-file-missing".to_string()),
                severity: Severity::Critical,
                title: format!("关键受控文件丢失: {path_str}"),
                detail: format!("基线文件 {path_str} 当前不存在，疑似被恶意删除"),
                evidence: ev,
                process_tree: None,
                remediation: "立即排查文件删除原因并从安全备份恢复。".to_string(),
                action,
            });
            continue;
        }

        let actual_hash = sha256_file(&entry.path).unwrap_or_else(|_| "<unreadable>".to_string());
        let actual_perm = file_perm_octal(&entry.path);
        let mtime = fs::metadata(&entry.path)
            .map(|m| format_mtime(&m))
            .unwrap_or_default();

        if actual_hash != entry.sha256 || actual_perm != entry.perm_octal {
            deduct = deduct.saturating_add(20);
            let mut reasons = Vec::new();
            if actual_hash != entry.sha256 {
                reasons.push("SHA-256 内容哈希变化".to_string());
            }
            if actual_perm != entry.perm_octal {
                reasons.push(format!(
                    "文件权限由 {} 变为 {}",
                    entry.perm_octal, actual_perm
                ));
            }
            let reason = reasons.join(" + ");

            let action = if is_sandbox_conf {
                Some(RemediationAction {
                    action_type: "restore_file".to_string(),
                    target: path_str.clone(),
                    label: "一键恢复基线文件".to_string(),
                })
            } else {
                Some(RemediationAction {
                    action_type: "accept_baseline".to_string(),
                    target: path_str.clone(),
                    label: "确认变更并更新基线".to_string(),
                })
            };

            let mut ev = BTreeMap::new();
            ev.insert("path".to_string(), json!(path_str));
            ev.insert("reason".to_string(), json!(reason));
            ev.insert("expected_hash".to_string(), json!(entry.sha256));
            ev.insert("actual_hash".to_string(), json!(actual_hash));
            ev.insert("expected_perm".to_string(), json!(entry.perm_octal));
            ev.insert("actual_perm".to_string(), json!(actual_perm));
            ev.insert("mtime".to_string(), json!(mtime));

            findings.push(Finding {
                id: format!("fim-{}", idx + 1),
                rule_id: Some("fim-sha256-mismatch".to_string()),
                severity: Severity::Critical,
                title: format!("检测到关键文件篡改: {path_str}"),
                detail: format!("文件 {path_str} 发生{reason}（修改时间：{mtime}）"),
                evidence: ev,
                process_tree: None,
                remediation: "核对文件内容差异；若为恶意篡改请立即从安全备份恢复，若为合法运维变更请更新基线。"
                    .to_string(),
                action,
            });
        }
    }

    let capped_deduct = deduct.min(35);
    let (status, summary) = if findings.is_empty() {
        (
            DetectorStatus::Ok,
            format!(
                "已校验 {total_files} 个关键系统/配置文件的 SHA-256 哈希与权限，全部与基线一致"
            ),
        )
    } else {
        (
            DetectorStatus::Critical,
            format!(
                "检测到 {}/{total_files} 个关键受控文件与 SHA-256 安全基线不一致",
                findings.len()
            ),
        )
    };

    DetectorResult {
        detector: "file_integrity".to_string(),
        title: "关键文件完整性（SHA-256 基线）检测".to_string(),
        status,
        risk_score_deduct: capped_deduct,
        summary,
        engine: "hostlens-rs/native".to_string(),
        duration_ms: t0.elapsed().as_millis() as u64,
        checked_at: now_iso(),
        recent_logins: Vec::new(),
        findings,
    }
}

fn format_mtime(meta: &fs::Metadata) -> String {
    let Ok(modified) = meta.modified() else {
        return String::new();
    };
    let dt: chrono::DateTime<chrono::Utc> = modified.into();
    dt.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

fn sanitize_id(input: &str) -> String {
    let clean: String = input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if clean.is_empty() {
        "unknown".to_string()
    } else {
        clean
    }
}

fn stable_short_hash(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(&digest[..4])
}
