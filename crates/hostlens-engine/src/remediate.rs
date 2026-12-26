//! Defense-in-depth whitelisted remediation engine (10 actions).
//!
//! Security guarantees:
//! - Strictly whitelisted action types; zero shell string interpolation (`Command::new` only).
//! - Strict `std::net::Ipv4Addr` validation + dynamic anti-self-lock protection (loopback, all local
//!   non-loopback NIC IPs, default gateway, and configured `protected_ips`).
//! - Strict anti-traversal checks rejecting `..` components before `fs::canonicalize`.
//! - Core system daemon + self-PID + ancestor-PID anti-kill protection.

use std::fs;
use std::net::Ipv4Addr;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use hostlens_core::models::now_iso;
use hostlens_core::{HostLensConfig, RemediationResult, RuleEngine};

use crate::detectors::is_protected_ip;
use crate::fim_watcher::{init_fim_baseline, sandbox_backup_path, sandbox_conf_path};

#[cfg(target_os = "linux")]
use crate::detectors::SUID_BASELINE_FILENAME;

/// System accounts that must never be locked or removed by automated remediation.
const SYSTEM_PROTECTED_USERS: &[&str] = &[
    "root",
    "bin",
    "daemon",
    "adm",
    "lp",
    "sync",
    "shutdown",
    "halt",
    "mail",
    "operator",
    "games",
    "ftp",
    "nobody",
    "systemd-network",
    "systemd-resolve",
    "dbus",
    "polkitd",
    "sshd",
    "postfix",
    "chrony",
    "apache",
    "www-data",
    "nginx",
    "syslog",
];

/// Core daemons that must never be terminated via automated `kill_process`.
pub const PROTECTED_PROCESS_COMMS: &[&str] = &[
    "systemd",
    "init",
    "sshd",
    "httpd",
    "apache2",
    "nginx",
    "firewalld",
    "dbus-daemon",
    "systemd-journald",
    "journald",
    "auditd",
    "rsyslogd",
    "crond",
    "cron",
    "dockerd",
    "containerd",
    "hostlens",
    "X",
    "Xorg",
    "gnome-shell",
];

/// Execute one of the 10 whitelisted remediation actions.
pub fn execute_remediation(
    action_type: &str,
    target: &str,
    config: &HostLensConfig,
    rules: &RuleEngine,
) -> RemediationResult {
    let t0 = Instant::now();
    let target = target.trim();

    let (ok, message, command) = match action_type {
        "block_ip" => action_block_ip(target, config),
        "unblock_ip" => action_unblock_ip(target),
        "kill_process" => action_kill_process(target),
        "lock_user" => action_lock_user(target, config),
        "remove_backdoor_user" => action_remove_backdoor_user(target, config),
        "clean_backdoor_sshkey" => action_clean_backdoor_sshkey(rules),
        "strip_suid" => action_strip_suid(target, config),
        "remove_demo_sudoers" => action_remove_demo_sudoers(target),
        "restore_file" => action_restore_file(target, config),
        "accept_baseline" => action_accept_baseline(config),
        _ => (
            false,
            format!("不支持的处置动作类型: {action_type}"),
            String::new(),
        ),
    };

    RemediationResult {
        ok,
        action_type: action_type.to_string(),
        target: target.to_string(),
        message,
        command,
        duration_ms: t0.elapsed().as_millis() as u64,
        executed_at: now_iso(),
    }
}

/// Validate a strict POSIX username (`[a-zA-Z0-9_-]{1,32}`).
pub fn is_valid_username(username: &str) -> bool {
    let len = username.len();
    (1..=32).contains(&len)
        && username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Check if a username is protected from automated locking or removal.
pub fn is_protected_user(username: &str, config: &HostLensConfig) -> bool {
    SYSTEM_PROTECTED_USERS.contains(&username)
        || config.protected_users.iter().any(|u| u.trim() == username)
}

/// Reject any path string containing empty value, NUL bytes, or `..` parent traversal segments.
pub fn has_path_traversal(raw_path: &str) -> bool {
    if raw_path.is_empty() || raw_path.contains('\0') {
        return true;
    }
    Path::new(raw_path)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

/// Validate a target IPv4 address string using `std::net::Ipv4Addr`.
pub fn parse_valid_ipv4(raw: &str) -> Result<Ipv4Addr, String> {
    raw.parse::<Ipv4Addr>()
        .map_err(|_| format!("非法 IPv4 地址参数 ({raw})"))
}

/// Return `true` if `/proc/<pid>/cmdline` bytes represent a Linux kernel thread (empty cmdline).
pub fn is_kernel_thread_cmdline(cmdline_bytes: &[u8]) -> bool {
    cmdline_bytes.is_empty()
}

// ============================================================================
// 1. block_ip / 2. unblock_ip
// ============================================================================

fn action_block_ip(target: &str, config: &HostLensConfig) -> (bool, String, String) {
    let ip = match parse_valid_ipv4(target) {
        Ok(ip) => ip,
        Err(msg) => return (false, msg, String::new()),
    };
    let ip_str = ip.to_string();
    if is_protected_ip(&ip_str, config) {
        return (
            false,
            format!("拒绝封禁受保护白名单/本机网卡/网关地址 ({ip_str})，防止宿主机失联"),
            String::new(),
        );
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;

        // Prefer firewall-cmd when firewalld is active, otherwise fall back to iptables.
        if is_firewalld_running() {
            let rich_rule = format!("rule family=\"ipv4\" source address=\"{ip_str}\" drop");
            let runtime = Command::new("firewall-cmd")
                .arg(format!("--add-rich-rule={rich_rule}"))
                .output();
            if let Ok(out) = runtime {
                if out.status.success() {
                    let _ = Command::new("firewall-cmd")
                        .arg("--permanent")
                        .arg(format!("--add-rich-rule={rich_rule}"))
                        .output();
                    return (
                        true,
                        format!("已通过 firewalld 封禁恶意来源 IP: {ip_str}"),
                        format!("firewall-cmd --add-rich-rule='{rich_rule}'"),
                    );
                }
            }
        }

        // Fallback: iptables (check existing first to stay idempotent)
        let exists = Command::new("iptables")
            .args(["-C", "INPUT", "-s", &ip_str, "-j", "DROP"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if exists {
            return (
                true,
                format!("来源 IP {ip_str} 已在 iptables 阻断列表中"),
                format!("iptables -I INPUT -s {ip_str} -j DROP"),
            );
        }
        match Command::new("iptables")
            .args(["-I", "INPUT", "-s", &ip_str, "-j", "DROP"])
            .output()
        {
            Ok(out) if out.status.success() => (
                true,
                format!("已通过 iptables 封禁恶意来源 IP: {ip_str}"),
                format!("iptables -I INPUT -s {ip_str} -j DROP"),
            ),
            Ok(out) => (
                false,
                format!(
                    "防火墙封禁 {ip_str} 失败: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                format!("iptables -I INPUT -s {ip_str} -j DROP"),
            ),
            Err(err) => (
                false,
                format!("无法调用 firewall-cmd 或 iptables 封禁 {ip_str}: {err}"),
                String::new(),
            ),
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        (
            false,
            format!("当前非 Linux 环境，无法执行防火墙封禁 ({ip_str})"),
            String::new(),
        )
    }
}

fn action_unblock_ip(target: &str) -> (bool, String, String) {
    let ip = match parse_valid_ipv4(target) {
        Ok(ip) => ip,
        Err(msg) => return (false, msg, String::new()),
    };
    let ip_str = ip.to_string();

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;

        let mut used_cmd = String::new();
        if is_firewalld_running() {
            let rich_rule = format!("rule family=\"ipv4\" source address=\"{ip_str}\" drop");
            let _ = Command::new("firewall-cmd")
                .arg(format!("--remove-rich-rule={rich_rule}"))
                .output();
            let _ = Command::new("firewall-cmd")
                .arg("--permanent")
                .arg(format!("--remove-rich-rule={rich_rule}"))
                .output();
            used_cmd = format!("firewall-cmd --remove-rich-rule='{rich_rule}'");
        }

        // Also clear any matching iptables DROP rule (idempotent)
        for _ in 0..4 {
            let removed = Command::new("iptables")
                .args(["-D", "INPUT", "-s", &ip_str, "-j", "DROP"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if !removed {
                break;
            }
            if used_cmd.is_empty() {
                used_cmd = format!("iptables -D INPUT -s {ip_str} -j DROP");
            }
        }

        if used_cmd.is_empty() {
            used_cmd = format!("iptables -D INPUT -s {ip_str} -j DROP");
        }

        (
            true,
            format!("已解除 IP {ip_str} 的防火墙封禁规则"),
            used_cmd,
        )
    }

    #[cfg(not(target_os = "linux"))]
    {
        (
            false,
            format!("当前非 Linux 环境，无法执行防火墙解封 ({ip_str})"),
            String::new(),
        )
    }
}

// ============================================================================
// 3. kill_process
// ============================================================================

fn action_kill_process(target: &str) -> (bool, String, String) {
    let Ok(pid) = target.parse::<u32>() else {
        return (false, format!("非法 PID 参数 ({target})"), String::new());
    };
    if pid <= 1 {
        return (
            false,
            format!("禁止终止系统核心进程 PID {pid}"),
            String::new(),
        );
    }
    let self_pid = std::process::id();
    if pid == self_pid {
        return (
            false,
            "防误杀保护：禁止终止 HostLens 自身服务进程".to_string(),
            String::new(),
        );
    }

    #[cfg(target_os = "linux")]
    {
        use std::thread;
        use std::time::Duration;

        // Protect entire ancestor chain of HostLens itself
        if is_ancestor_pid_linux(self_pid, pid) {
            return (
                false,
                format!("防误杀保护：禁止终止 HostLens 祖先进程 (PID {pid})"),
                String::new(),
            );
        }

        let proc_dir = PathBuf::from(format!("/proc/{pid}"));
        if !proc_dir.exists() {
            return (
                true,
                format!("进程 PID {pid} 已结束"),
                format!("kill(SIGKILL, {pid})"),
            );
        }

        let comm = fs::read_to_string(proc_dir.join("comm"))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        // Kernel threads have an empty /proc/<pid>/cmdline and must never be signalled.
        if let Ok(cmdline_bytes) = fs::read(proc_dir.join("cmdline")) {
            if is_kernel_thread_cmdline(&cmdline_bytes) {
                return (
                    false,
                    format!("防误杀保护：禁止终止 Linux 内核线程 ({comm} / PID {pid})"),
                    String::new(),
                );
            }
        }

        if PROTECTED_PROCESS_COMMS.contains(&comm.as_str()) {
            return (
                false,
                format!("防误杀保护：禁止终止核心系统或托管服务进程 ({comm} / PID {pid})"),
                String::new(),
            );
        }

        // SAFETY: Sending SIGTERM/SIGKILL to a validated non-system user PID.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        thread::sleep(Duration::from_millis(200));
        if proc_dir.exists() {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
        }

        (
            true,
            format!("已成功终止可疑进程 PID {pid} ({comm})"),
            format!("libc::kill({pid}, SIGTERM/SIGKILL)"),
        )
    }

    #[cfg(not(target_os = "linux"))]
    {
        (
            false,
            format!("当前非 Linux 环境，无法执行进程终止 (PID {pid})"),
            String::new(),
        )
    }
}

// ============================================================================
// 4. lock_user / 5. remove_backdoor_user
// ============================================================================

fn action_lock_user(target: &str, config: &HostLensConfig) -> (bool, String, String) {
    if !is_valid_username(target) {
        return (false, format!("非法用户名参数 ({target})"), String::new());
    }
    if is_protected_user(target, config) {
        return (
            false,
            format!("防误操作保护：禁止锁定受保护系统或白名单账号 ({target})"),
            String::new(),
        );
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        let _ = Command::new("passwd").args(["-l", target]).output();
        let _ = Command::new("usermod")
            .args(["-s", "/sbin/nologin", target])
            .output();
        (
            true,
            format!("已锁定高危账号 {target} 并禁用其交互式登录 Shell"),
            format!("passwd -l {target}; usermod -s /sbin/nologin {target}"),
        )
    }

    #[cfg(not(target_os = "linux"))]
    {
        (
            false,
            format!("当前非 Linux 环境，无法锁定系统账号 ({target})"),
            String::new(),
        )
    }
}

fn action_remove_backdoor_user(target: &str, config: &HostLensConfig) -> (bool, String, String) {
    if !is_valid_username(target) {
        return (false, format!("非法用户名参数 ({target})"), String::new());
    }
    if is_protected_user(target, config) {
        return (
            false,
            format!("防误操作保护：禁止移除受保护系统或白名单账号 ({target})"),
            String::new(),
        );
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;
        if target.starts_with("hostlens_demo_") {
            let _ = Command::new("userdel").args(["-f", target]).output();
            let _ = fs::remove_dir_all(Path::new("/home").join(target));
            let _ = fs::remove_file(Path::new("/var/spool/mail").join(target));
            let _ = init_fim_baseline(&config.data_dir, &config.sandbox_dir, &config.fim_paths);
            (
                true,
                format!("已彻底清除演练后门账号 {target} 并刷新账号文件基线"),
                format!("userdel -f {target}"),
            )
        } else {
            let _ = Command::new("passwd").args(["-l", target]).output();
            let _ = Command::new("usermod")
                .args(["-s", "/sbin/nologin", target])
                .output();
            (
                true,
                format!("已锁定可疑账号 {target} 并禁用交互式登录（防误删数据仅锁定）"),
                format!("passwd -l {target}; usermod -s /sbin/nologin {target}"),
            )
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        (
            false,
            format!("当前非 Linux 环境，无法移除系统账号 ({target})"),
            String::new(),
        )
    }
}

// ============================================================================
// 6. clean_backdoor_sshkey
// ============================================================================

/// Pure filter removing lines matched by `RuleEngine::match_ssh_key` from `authorized_keys`.
pub fn filter_clean_authorized_keys(content: &str, rules: &RuleEngine) -> (String, usize) {
    let mut kept = Vec::new();
    let mut removed = 0usize;
    for line in content.lines() {
        if !rules.match_ssh_key(line).is_empty() {
            removed += 1;
        } else {
            kept.push(line);
        }
    }
    let mut out = kept.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    (out, removed)
}

/// Atomically rewrite an `authorized_keys` file by writing cleaned content to a sibling
/// temporary file with `0600` permissions, flushing it, and replacing the target via `fs::rename`.
/// Never truncates the destination in place, preventing accidental SSH lockout on partial writes.
pub fn clean_authorized_keys_file_atomic(
    auth_keys: &Path,
    rules: &RuleEngine,
) -> Result<usize, String> {
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    let content = fs::read_to_string(auth_keys)
        .map_err(|err| format!("无法读取 {}: {err}", auth_keys.display()))?;
    let (cleaned, removed) = filter_clean_authorized_keys(&content, rules);

    let parent = auth_keys
        .parent()
        .ok_or_else(|| format!("无效的密钥文件路径: {}", auth_keys.display()))?;
    let file_name = auth_keys
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("authorized_keys");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(
        ".{file_name}.hostlens.tmp.{}.{}",
        std::process::id(),
        nanos
    ));

    let write_result = (|| -> Result<(), String> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut tmp_file = opts
            .open(&tmp_path)
            .map_err(|err| format!("创建临时密钥文件失败: {err}"))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
                .map_err(|err| format!("设置临时密钥文件 0600 权限失败: {err}"))?;
        }

        tmp_file
            .write_all(cleaned.as_bytes())
            .map_err(|err| format!("写入临时密钥文件失败: {err}"))?;
        let _ = tmp_file.sync_all();
        drop(tmp_file);

        fs::rename(&tmp_path, auth_keys)
            .map_err(|err| format!("原子替换 {} 失败: {err}", auth_keys.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(auth_keys, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(removed)
}

fn action_clean_backdoor_sshkey(rules: &RuleEngine) -> (bool, String, String) {
    #[cfg(target_os = "linux")]
    {
        let auth_keys = Path::new("/root/.ssh/authorized_keys");
        if !auth_keys.exists() {
            return (true, "未发现可疑公钥文件".to_string(), String::new());
        }
        match clean_authorized_keys_file_atomic(auth_keys, rules) {
            Ok(removed) => (
                true,
                format!(
                    "已通过原子替换从 /root/.ssh/authorized_keys 清除 {removed} 条可疑公钥并加固权限为 0600"
                ),
                "hostlens::clean_backdoor_sshkey_atomic(/root/.ssh/authorized_keys, 0600)"
                    .to_string(),
            ),
            Err(err) => (false, err, String::new()),
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = rules;
        (
            false,
            "当前非 Linux 环境，无法清理 /root/.ssh/authorized_keys".to_string(),
            String::new(),
        )
    }
}

// ============================================================================
// 7. strip_suid
// ============================================================================

fn action_strip_suid(target: &str, config: &HostLensConfig) -> (bool, String, String) {
    if has_path_traversal(target) {
        return (
            false,
            format!("安全校验拒绝：目标路径包含非法目录穿越字符 ({target})"),
            String::new(),
        );
    }

    let Ok(canon) = fs::canonicalize(target) else {
        return (
            false,
            format!("目标文件不存在或无法解析: {target}"),
            String::new(),
        );
    };
    if !canon.is_file() {
        return (
            false,
            format!("目标路径不是常规文件: {}", canon.display()),
            String::new(),
        );
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;

        // Refuse to strip SUID from any binary present in the clean system SUID baseline.
        let baseline_path = Path::new(&config.data_dir).join(SUID_BASELINE_FILENAME);
        if let Ok(text) = fs::read_to_string(&baseline_path) {
            let canon_str = canon.display().to_string();
            for line in text.lines().map(str::trim).filter(|s| !s.is_empty()) {
                if line == canon_str {
                    return (
                        false,
                        format!("拒绝修改系统安全基线内的合法二进制文件 ({canon_str})"),
                        String::new(),
                    );
                }
                if let Ok(base_canon) = fs::canonicalize(line) {
                    if base_canon == canon {
                        return (
                            false,
                            format!("拒绝修改系统安全基线内的合法二进制文件 ({canon_str})"),
                            String::new(),
                        );
                    }
                }
            }
        }

        let mut allowed_roots = vec![
            PathBuf::from("/tmp"),
            PathBuf::from("/var/tmp"),
            PathBuf::from("/usr/bin"),
            PathBuf::from("/usr/sbin"),
            PathBuf::from("/bin"),
            PathBuf::from("/sbin"),
            PathBuf::from(&config.sandbox_dir),
        ];
        allowed_roots = allowed_roots
            .into_iter()
            .map(|p| fs::canonicalize(&p).unwrap_or(p))
            .collect();

        let in_scope = allowed_roots.iter().any(|root| canon.starts_with(root));
        if !in_scope {
            return (
                false,
                format!(
                    "目标路径不在允许剥离 SUID 的安全范围内 ({})",
                    canon.display()
                ),
                String::new(),
            );
        }

        let Ok(meta) = fs::metadata(&canon) else {
            return (false, "无法读取目标文件元数据".to_string(), String::new());
        };
        let new_mode = meta.permissions().mode() & !0o6000;
        if let Err(err) = fs::set_permissions(&canon, fs::Permissions::from_mode(new_mode)) {
            return (false, format!("剥离 SUID 特权位失败: {err}"), String::new());
        }

        (
            true,
            format!("已剥离异常文件 {} 的 SUID/SGID 特权位", canon.display()),
            format!("chmod {:o} {}", new_mode & 0o7777, canon.display()),
        )
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        (
            false,
            format!("当前非 Linux 环境，无法剥离 SUID 位 ({})", canon.display()),
            String::new(),
        )
    }
}

// ============================================================================
// 8. remove_demo_sudoers
// ============================================================================

fn action_remove_demo_sudoers(target: &str) -> (bool, String, String) {
    if has_path_traversal(target) {
        return (
            false,
            format!("安全校验拒绝：目标路径包含非法目录穿越字符 ({target})"),
            String::new(),
        );
    }

    let Ok(canon) = fs::canonicalize(target) else {
        return (
            false,
            format!("目标 sudoers 规则文件不存在: {target}"),
            String::new(),
        );
    };

    let sudoers_dir =
        fs::canonicalize("/etc/sudoers.d").unwrap_or_else(|_| PathBuf::from("/etc/sudoers.d"));
    let valid_parent = canon.parent() == Some(sudoers_dir.as_path());
    let valid_name = canon
        .file_name()
        .and_then(|s| s.to_str())
        .map(|n| n.starts_with("hostlens_demo_"))
        .unwrap_or(false);

    if !valid_parent || !valid_name {
        return (
            false,
            "仅允许自动删除 /etc/sudoers.d/hostlens_demo_* 隔离演练规则文件，系统 sudoers 请人工审计"
                .to_string(),
            String::new(),
        );
    }

    match fs::remove_file(&canon) {
        Ok(()) => (
            true,
            format!("已清除高危 sudoers 提权规则文件: {}", canon.display()),
            format!("fs::remove_file({})", canon.display()),
        ),
        Err(err) => (false, format!("删除规则文件失败: {err}"), String::new()),
    }
}

// ============================================================================
// 9. restore_file
// ============================================================================

fn action_restore_file(target: &str, config: &HostLensConfig) -> (bool, String, String) {
    if has_path_traversal(target) {
        return (
            false,
            format!("安全校验拒绝：目标路径包含非法目录穿越字符 ({target})"),
            String::new(),
        );
    }

    let expected_conf = sandbox_conf_path(&config.sandbox_dir);
    let expected_backup = sandbox_backup_path(&config.data_dir);

    let resolved_expected = resolve_path_even_if_missing(&expected_conf);
    let resolved_target = resolve_path_even_if_missing(Path::new(target));

    if resolved_target != resolved_expected {
        return (
            false,
            format!(
                "仅支持自动回滚受管沙箱配置文件 ({})",
                expected_conf.display()
            ),
            String::new(),
        );
    }

    if !expected_backup.is_file() {
        return (
            false,
            format!("基线备份文件不存在: {}", expected_backup.display()),
            String::new(),
        );
    }

    if let Err(err) = fs::copy(&expected_backup, &expected_conf) {
        return (
            false,
            format!("从基线备份恢复文件失败: {err}"),
            String::new(),
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&expected_conf, fs::Permissions::from_mode(0o644));
    }

    (
        true,
        format!("已从 SHA-256 基线备份完整恢复 {}", expected_conf.display()),
        format!(
            "copy {} -> {} (0644)",
            expected_backup.display(),
            expected_conf.display()
        ),
    )
}

// ============================================================================
// 10. accept_baseline
// ============================================================================

fn action_accept_baseline(config: &HostLensConfig) -> (bool, String, String) {
    match init_fim_baseline(&config.data_dir, &config.sandbox_dir, &config.fim_paths) {
        Ok(entries) => (
            true,
            format!(
                "已确认当前文件状态并刷新 {} 个受控文件的 SHA-256 完整性基线",
                entries.len()
            ),
            "hostlens::init_fim_baseline()".to_string(),
        ),
        Err(err) => (
            false,
            format!("刷新 SHA-256 完整性基线失败: {err}"),
            String::new(),
        ),
    }
}

fn resolve_path_even_if_missing(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = fs::canonicalize(path) {
        return Some(canon);
    }
    let parent = path.parent()?;
    let fname = path.file_name()?;
    let canon_parent = fs::canonicalize(parent).ok()?;
    Some(canon_parent.join(fname))
}

#[cfg(target_os = "linux")]
fn is_firewalld_running() -> bool {
    use std::process::Command;
    Command::new("firewall-cmd")
        .arg("--state")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn is_ancestor_pid_linux(start_pid: u32, candidate: u32) -> bool {
    use crate::procfs::parse_proc_pid_stat;
    let mut cur = start_pid;
    let mut seen = std::collections::HashSet::new();
    for _ in 0..32 {
        if cur == 0 || !seen.insert(cur) {
            break;
        }
        let Ok(stat_text) = fs::read_to_string(format!("/proc/{cur}/stat")) else {
            break;
        };
        let Some(stat) = parse_proc_pid_stat(&stat_text) else {
            break;
        };
        if stat.ppid == candidate {
            return true;
        }
        if stat.ppid <= 1 {
            break;
        }
        cur = stat.ppid;
    }
    false
}
