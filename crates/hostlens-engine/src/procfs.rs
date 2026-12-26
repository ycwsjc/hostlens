//! Pure-Rust `/proc`, `/etc`, and authentication log parsers.
//!
//! All parsing functions operate on `&str` inputs so they compile and pass
//! deterministic unit tests identically on both Windows and Linux musl.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hostlens_core::{MemoryMetrics, ProcessNode, RecentLogin};

/// Raw cumulative CPU jiffies from the aggregate `cpu` line of `/proc/stat`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuJiffies {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl CpuJiffies {
    pub fn total(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    /// Compute `(usage_pct, user_pct, sys_pct, iowait_pct)` from two snapshots.
    pub fn delta_percentages(prev: &Self, curr: &Self) -> (f64, f64, f64, f64) {
        let du = curr
            .user
            .saturating_sub(prev.user)
            .saturating_add(curr.nice.saturating_sub(prev.nice));
        let ds = curr
            .system
            .saturating_sub(prev.system)
            .saturating_add(curr.irq.saturating_sub(prev.irq))
            .saturating_add(curr.softirq.saturating_sub(prev.softirq));
        let di = curr.idle.saturating_sub(prev.idle);
        let dw = curr.iowait.saturating_sub(prev.iowait);
        let dst = curr.steal.saturating_sub(prev.steal);

        let total = du
            .saturating_add(ds)
            .saturating_add(di)
            .saturating_add(dw)
            .saturating_add(dst);

        if total == 0 {
            return (0.0, 0.0, 0.0, 0.0);
        }

        let total_f = total as f64;
        let busy = total.saturating_sub(di).saturating_sub(dw) as f64;
        let usage = (busy * 100.0 / total_f).clamp(0.0, 100.0);
        let user = (du as f64 * 100.0 / total_f).clamp(0.0, 100.0);
        let sys = (ds as f64 * 100.0 / total_f).clamp(0.0, 100.0);
        let iowait = (dw as f64 * 100.0 / total_f).clamp(0.0, 100.0);

        (round2(usage), round2(user), round2(sys), round2(iowait))
    }
}

/// Parse the aggregate `cpu ` row from `/proc/stat`.
pub fn parse_proc_stat(content: &str) -> Option<CpuJiffies> {
    let line = content.lines().find(|l| l.starts_with("cpu "))?;
    let mut parts = line.split_whitespace();
    let _label = parts.next()?;
    let next_u64 = |it: &mut std::str::SplitWhitespace<'_>| {
        it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0)
    };
    Some(CpuJiffies {
        user: next_u64(&mut parts),
        nice: next_u64(&mut parts),
        system: next_u64(&mut parts),
        idle: next_u64(&mut parts),
        iowait: next_u64(&mut parts),
        irq: next_u64(&mut parts),
        softirq: next_u64(&mut parts),
        steal: next_u64(&mut parts),
    })
}

/// Parse `/proc/meminfo` into `MemoryMetrics` and return `(metrics, total_mem_kb)`.
pub fn parse_meminfo(content: &str) -> (MemoryMetrics, u64) {
    let mut mem_total_kb = 0u64;
    let mut mem_avail_kb = None;
    let mut mem_free_kb = 0u64;
    let mut buffers_kb = 0u64;
    let mut cached_kb = 0u64;
    let mut swap_total_kb = 0u64;
    let mut swap_free_kb = 0u64;

    for line in content.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let val = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        match key.trim() {
            "MemTotal" => mem_total_kb = val,
            "MemAvailable" => mem_avail_kb = Some(val),
            "MemFree" => mem_free_kb = val,
            "Buffers" => buffers_kb = val,
            "Cached" => cached_kb = val,
            "SwapTotal" => swap_total_kb = val,
            "SwapFree" => swap_free_kb = val,
            _ => {}
        }
    }

    let avail_kb = mem_avail_kb.unwrap_or_else(|| {
        mem_free_kb
            .saturating_add(buffers_kb)
            .saturating_add(cached_kb)
    });
    let used_kb = mem_total_kb.saturating_sub(avail_kb);
    let used_pct = if mem_total_kb > 0 {
        round2((used_kb as f64 * 100.0 / mem_total_kb as f64).clamp(0.0, 100.0))
    } else {
        0.0
    };

    let swap_used_kb = swap_total_kb.saturating_sub(swap_free_kb);
    let swap_pct = if swap_total_kb > 0 {
        round2((swap_used_kb as f64 * 100.0 / swap_total_kb as f64).clamp(0.0, 100.0))
    } else {
        0.0
    };

    let metrics = MemoryMetrics {
        total_mb: mem_total_kb / 1024,
        used_mb: used_kb / 1024,
        avail_mb: avail_kb / 1024,
        used_pct,
        swap_total_mb: swap_total_kb / 1024,
        swap_used_mb: swap_used_kb / 1024,
        swap_pct,
    };
    (metrics, mem_total_kb)
}

/// Parse `/proc/loadavg` into `(load_1m, load_5m, load_15m)`.
pub fn parse_loadavg(content: &str) -> (f64, f64, f64) {
    let mut parts = content.split_whitespace();
    let l1 = parts
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    let l5 = parts
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    let l15 = parts
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    (round2(l1), round2(l5), round2(l15))
}

/// Parse `/proc/uptime` returning fractional uptime seconds.
pub fn parse_uptime_secs(content: &str) -> f64 {
    content
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0)
}

/// Parse `/proc/net/dev` summing total `(rx_bytes, tx_bytes)` across non-loopback physical/virtual NICs.
pub fn parse_net_dev(content: &str) -> (u64, u64) {
    let mut rx_total = 0u64;
    let mut tx_total = 0u64;

    for line in content.lines().skip(2) {
        let Some((iface_raw, stats_raw)) = line.split_once(':') else {
            continue;
        };
        let iface = iface_raw.trim();
        if iface.is_empty() || iface == "lo" || iface.starts_with("virbr") {
            continue;
        }
        let cols: Vec<&str> = stats_raw.split_whitespace().collect();
        if cols.len() >= 9 {
            let rx = cols[0].parse::<u64>().unwrap_or(0);
            let tx = cols[8].parse::<u64>().unwrap_or(0);
            rx_total = rx_total.saturating_add(rx);
            tx_total = tx_total.saturating_add(tx);
        }
    }

    (rx_total, tx_total)
}

/// Check if a block device name from `/proc/diskstats` is a whole physical disk (not a partition).
pub fn is_whole_disk_name(name: &str) -> bool {
    if let Some(rest) = name
        .strip_prefix("sd")
        .or_else(|| name.strip_prefix("vd"))
        .or_else(|| name.strip_prefix("hd"))
        .or_else(|| name.strip_prefix("xvd"))
    {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_lowercase());
    }
    if let Some(rest) = name.strip_prefix("nvme") {
        // nvme0n1 is whole disk; nvme0n1p1 is partition
        if let Some((ctrl, ns)) = rest.split_once('n') {
            return !ctrl.is_empty()
                && ctrl.bytes().all(|b| b.is_ascii_digit())
                && !ns.is_empty()
                && ns.bytes().all(|b| b.is_ascii_digit());
        }
    }
    if let Some(rest) = name.strip_prefix("mmcblk") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Parse `/proc/diskstats` summing `(sectors_read, sectors_written)` across whole physical disks.
pub fn parse_diskstats(content: &str) -> (u64, u64) {
    let mut read_sectors = 0u64;
    let mut write_sectors = 0u64;

    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let dev = cols[2];
        if !is_whole_disk_name(dev) {
            continue;
        }
        let r = cols[5].parse::<u64>().unwrap_or(0);
        let w = cols[9].parse::<u64>().unwrap_or(0);
        read_sectors = read_sectors.saturating_add(r);
        write_sectors = write_sectors.saturating_add(w);
    }

    (read_sectors, write_sectors)
}

/// One mount record parsed from `/proc/mounts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub device: String,
    pub mount_point: String,
    pub fs_type: String,
}

/// Unescape octal escape sequences in `/proc/mounts` paths (e.g. `\040` -> space).
pub fn unescape_mount_path(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct = &raw[i + 1..i + 4];
            if oct.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                if let Ok(val) = u8::from_str_radix(oct, 8) {
                    out.push(val as char);
                    i += 4;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Parse `/proc/mounts` filtering out virtual/pseudo filesystems and duplicate devices.
pub fn parse_mounts(content: &str) -> Vec<MountEntry> {
    const IGNORED_FS: &[&str] = &[
        "tmpfs",
        "devtmpfs",
        "proc",
        "sysfs",
        "cgroup",
        "cgroup2",
        "devpts",
        "mqueue",
        "hugetlbfs",
        "debugfs",
        "tracefs",
        "securityfs",
        "pstore",
        "configfs",
        "fusectl",
        "autofs",
        "rpc_pipefs",
        "nfsd",
        "binfmt_misc",
        "iso9660",
        "squashfs",
        "overlay",
        "nsfs",
        "efivarfs",
        "selinuxfs",
        "bpf",
    ];

    let mut entries = Vec::new();
    let mut seen_devices = std::collections::HashSet::new();
    let mut seen_mounts = std::collections::HashSet::new();

    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let device = cols[0];
        let mount_point = unescape_mount_path(cols[1]);
        let fs_type = cols[2];

        if IGNORED_FS.contains(&fs_type) {
            continue;
        }
        // Only keep real block/network devices or rootfs
        if !device.starts_with('/') && mount_point != "/" {
            continue;
        }
        if !seen_mounts.insert(mount_point.clone()) {
            continue;
        }
        // Keep root even if another bind mount shares device; deduplicate other duplicates
        if mount_point != "/" && !seen_devices.insert(device.to_string()) {
            continue;
        }
        if mount_point == "/" {
            seen_devices.insert(device.to_string());
        }

        entries.push(MountEntry {
            device: device.to_string(),
            mount_point,
            fs_type: fs_type.to_string(),
        });
    }

    entries
}

/// Parsed fields from `/proc/<pid>/stat`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcPidStat {
    pub pid: u32,
    pub comm: String,
    pub state: char,
    pub ppid: u32,
    pub utime: u64,
    pub stime: u64,
    pub starttime: u64,
    pub rss_pages: u64,
}

/// Parse `/proc/<pid>/stat` safely handling spaces and parentheses inside `(comm)`.
pub fn parse_proc_pid_stat(content: &str) -> Option<ProcPidStat> {
    let trimmed = content.trim();
    let lparen = trimmed.find('(')?;
    let rparen = trimmed.rfind(')')?;
    if rparen <= lparen {
        return None;
    }

    let pid = trimmed[..lparen].trim().parse::<u32>().ok()?;
    let comm = trimmed[lparen + 1..rparen].to_string();
    let rest = trimmed[rparen + 1..].trim();
    let fields: Vec<&str> = rest.split_whitespace().collect();
    if fields.len() < 22 {
        return None;
    }

    let state = fields[0].chars().next().unwrap_or('?');
    let ppid = fields[1].parse::<u32>().unwrap_or(0);
    let utime = fields[11].parse::<u64>().unwrap_or(0);
    let stime = fields[12].parse::<u64>().unwrap_or(0);
    let starttime = fields[19].parse::<u64>().unwrap_or(0);
    // rss can theoretically be negative in bizarre kernels, guard with i64 -> u64
    let rss_pages = fields[21]
        .parse::<i64>()
        .ok()
        .map(|v| v.max(0) as u64)
        .unwrap_or(0);

    Some(ProcPidStat {
        pid,
        comm,
        state,
        ppid,
        utime,
        stime,
        starttime,
        rss_pages,
    })
}

/// Parse real UID from `/proc/<pid>/status`.
pub fn parse_proc_status_uid(content: &str) -> Option<u32> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse::<u32>().ok();
        }
    }
    None
}

/// Parse `VmRSS` in kilobytes from `/proc/<pid>/status`.
pub fn parse_proc_status_vmrss_kb(content: &str) -> Option<u64> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

/// Socket row parsed from `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcNetSocket {
    pub proto: String,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    /// Hex state code (e.g. `0x01` ESTABLISHED, `0x02` SYN_SENT, `0x0A` LISTEN, `0x07` CLOSE).
    pub state: u8,
    pub inode: u64,
}

impl ProcNetSocket {
    pub fn local_addr_string(&self) -> String {
        match self.local_ip {
            IpAddr::V4(ip) => format!("{ip}:{}", self.local_port),
            IpAddr::V6(ip) => format!("[{ip}]:{}", self.local_port),
        }
    }

    pub fn remote_addr_string(&self) -> String {
        match self.remote_ip {
            IpAddr::V4(ip) => format!("{ip}:{}", self.remote_port),
            IpAddr::V6(ip) => format!("[{ip}]:{}", self.remote_port),
        }
    }

    pub fn state_name(&self) -> &'static str {
        match self.state {
            0x01 => "ESTABLISHED",
            0x02 => "SYN_SENT",
            0x03 => "SYN_RECV",
            0x04 => "FIN_WAIT1",
            0x05 => "FIN_WAIT2",
            0x06 => "TIME_WAIT",
            0x07 => "CLOSE",
            0x08 => "CLOSE_WAIT",
            0x09 => "LAST_ACK",
            0x0A => "LISTEN",
            0x0B => "CLOSING",
            _ => "UNKNOWN",
        }
    }
}

/// Decode a Linux `/proc/net/tcp` or `/proc/net/udp` hex `ADDR:PORT` pair (little-endian word on x86_64).
pub fn decode_proc_net_ipv4_endpoint(hex_endpoint: &str) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = hex_endpoint.split_once(':')?;
    if addr_hex.len() != 8 {
        return None;
    }
    let addr_word = u32::from_str_radix(addr_hex, 16).ok()?;
    let bytes = addr_word.to_ne_bytes();
    let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((IpAddr::V4(ip), port))
}

/// Decode a Linux `/proc/net/tcp6` or `/proc/net/udp6` 32-hex-char `ADDR:PORT` pair.
pub fn decode_proc_net_ipv6_endpoint(hex_endpoint: &str) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = hex_endpoint.split_once(':')?;
    if addr_hex.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for idx in 0..4 {
        let word = u32::from_str_radix(&addr_hex[idx * 8..(idx + 1) * 8], 16).ok()?;
        let bytes = word.to_ne_bytes();
        octets[idx * 4..idx * 4 + 4].copy_from_slice(&bytes);
    }
    let ip = Ipv6Addr::from(octets);
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((IpAddr::V6(ip), port))
}

/// Parse `/proc/net/{tcp,tcp6,udp,udp6}` content into structured socket entries.
pub fn parse_proc_net_table(content: &str, proto: &str, is_ipv6: bool) -> Vec<ProcNetSocket> {
    let mut sockets = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let local = if is_ipv6 {
            decode_proc_net_ipv6_endpoint(cols[1])
        } else {
            decode_proc_net_ipv4_endpoint(cols[1])
        };
        let remote = if is_ipv6 {
            decode_proc_net_ipv6_endpoint(cols[2])
        } else {
            decode_proc_net_ipv4_endpoint(cols[2])
        };
        let (Some((local_ip, local_port)), Some((remote_ip, remote_port))) = (local, remote) else {
            continue;
        };
        let state = u8::from_str_radix(cols[3], 16).unwrap_or(0);
        let inode = cols[9].parse::<u64>().unwrap_or(0);

        sockets.push(ProcNetSocket {
            proto: proto.to_string(),
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            state,
            inode,
        });
    }
    sockets
}

/// Parse `/proc/net/route` to locate the default IPv4 gateway address without spawning `ip route`.
pub fn parse_default_gateway(content: &str) -> Option<Ipv4Addr> {
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        // Destination 00000000 with RTF_UP (0x1) & RTF_GATEWAY (0x2)
        if cols[1] == "00000000" {
            let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
            if (flags & 0x3) == 0x3 {
                if let Ok(gw_word) = u32::from_str_radix(cols[2], 16) {
                    let b = gw_word.to_ne_bytes();
                    let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                    if !ip.is_unspecified() {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

/// Extract socket inode from a `/proc/<pid>/fd/<n>` symlink target like `socket:[12345]`.
pub fn parse_socket_inode_link(target: &str) -> Option<u64> {
    target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse::<u64>()
        .ok()
}

/// Parsed entry from `/etc/passwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

/// Parse `/etc/passwd` entries.
pub fn parse_passwd(content: &str) -> Vec<PasswdEntry> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(':').collect();
        if parts.len() < 7 {
            continue;
        }
        let Ok(uid) = parts[2].parse::<u32>() else {
            continue;
        };
        let gid = parts[3].parse::<u32>().unwrap_or(0);
        out.push(PasswdEntry {
            username: parts[0].to_string(),
            uid,
            gid,
            home: parts[5].to_string(),
            shell: parts[6].to_string(),
        });
    }
    out
}

/// Build a UID -> username map from `/etc/passwd` text.
pub fn build_uid_map(passwd_content: &str) -> HashMap<u32, String> {
    let mut map = HashMap::new();
    for entry in parse_passwd(passwd_content) {
        map.entry(entry.uid).or_insert(entry.username);
    }
    map
}

/// Parse `/etc/shadow` into `username -> password_hash_field`.
pub fn parse_shadow(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split(':');
        let Some(user) = parts.next() else { continue };
        let Some(hash) = parts.next() else { continue };
        if !user.is_empty() {
            map.insert(user.to_string(), hash.to_string());
        }
    }
    map
}

/// Determine whether a login shell permits interactive login sessions.
pub fn is_interactive_login_shell(shell: &str) -> bool {
    let s = shell.trim();
    if s.is_empty() {
        return false;
    }
    !(s.ends_with("/nologin")
        || s.ends_with("/false")
        || s == "/sbin/shutdown"
        || s == "/sbin/halt"
        || s == "/bin/sync"
        || s == "/usr/sbin/nologin"
        || s == "/bin/false")
}

/// Extract recent accepted SSH logins from `/var/log/secure` or `/var/log/auth.log`.
pub fn parse_recent_ssh_logins(content: &str, max_items: usize) -> Vec<RecentLogin> {
    let mut items = Vec::new();
    for line in content.lines() {
        let Some(pos) = line.find("Accepted ") else {
            continue;
        };
        let tail = &line[pos..];
        let tokens: Vec<&str> = tail.split_whitespace().collect();
        // Format: Accepted <method> for <user> from <ip> port <port> ...
        if tokens.len() >= 6 && tokens[2] == "for" && tokens[4] == "from" {
            let method = tokens[1];
            if method != "password" && method != "publickey" && method != "keyboard-interactive/pam"
            {
                continue;
            }
            let user = tokens[3];
            let ip = tokens[5];
            let prefix_tokens: Vec<&str> = line.split_whitespace().take(3).collect();
            let time = if prefix_tokens.len() >= 3 {
                // Support both ISO-8601 (Debian/Ubuntu rsyslog) and traditional syslog `Dec 24 12:00:01`
                if prefix_tokens[0].contains('T') {
                    prefix_tokens[0].to_string()
                } else {
                    prefix_tokens.join(" ")
                }
            } else {
                String::new()
            };
            items.push(RecentLogin {
                time,
                method: method.to_string(),
                user: user.to_string(),
                ip: ip.to_string(),
            });
        }
    }

    items.reverse();
    items.truncate(max_items);
    items
}

/// Parse `PRETTY_NAME` from `/etc/os-release`.
pub fn parse_os_release_pretty_name(content: &str) -> Option<String> {
    for line in content.lines() {
        if let Some(val) = line.strip_prefix("PRETTY_NAME=") {
            return Some(val.trim().trim_matches('"').trim_matches('\'').to_string());
        }
    }
    None
}

/// Parse CPU model name and logical processor count from `/proc/cpuinfo`.
pub fn parse_cpuinfo(content: &str) -> (usize, String) {
    let mut cores = 0usize;
    let mut model = String::new();
    for line in content.lines() {
        if line.starts_with("processor") && line.contains(':') {
            cores += 1;
        } else if model.is_empty() && line.starts_with("model name") {
            if let Some((_, val)) = line.split_once(':') {
                model = val.trim().to_string();
            }
        }
    }
    if model.is_empty() {
        model = "Linux CPU".to_string();
    }
    (cores.max(1), model)
}

/// Build a process attack chain from `start_pid` up to PID 1 using a caller-supplied
/// lookup closure (abstracted for deterministic unit testing on any OS).
pub fn build_process_chain_with<F>(start_pid: u32, mut lookup: F) -> Vec<ProcessNode>
where
    F: FnMut(u32) -> Option<ProcessNode>,
{
    let mut chain = Vec::new();
    let mut visited = std::collections::HashSet::new();
    let mut cur = start_pid;

    for _ in 0..16 {
        if cur == 0 || !visited.insert(cur) {
            break;
        }
        let Some(node) = lookup(cur) else {
            break;
        };
        let next_ppid = node.ppid;
        chain.push(node);
        if cur == 1 || next_ppid == 0 {
            break;
        }
        cur = next_ppid;
    }

    chain.reverse();
    chain
}

#[cfg(target_os = "linux")]
pub fn read_process_tree_linux(start_pid: u32, uid_map: &HashMap<u32, String>) -> Vec<ProcessNode> {
    use std::fs;

    build_process_chain_with(start_pid, |pid| {
        let stat_text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let stat = parse_proc_pid_stat(&stat_text)?;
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
        let cmdline = read_proc_cmdline_linux(pid).unwrap_or_else(|| format!("[{}]", stat.comm));

        Some(ProcessNode {
            pid: stat.pid,
            ppid: stat.ppid,
            user,
            comm: stat.comm,
            exe,
            cmdline,
        })
    })
}

#[cfg(target_os = "linux")]
pub fn read_proc_cmdline_linux(pid: u32) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if raw.is_empty() {
        return None;
    }
    let text = raw
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s))
        .collect::<Vec<_>>()
        .join(" ");
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Scan `/proc/<pid>/fd/*` ONLY to resolve socket inodes present in `target_inodes`.
#[cfg(target_os = "linux")]
pub fn map_socket_inodes_to_pids_linux(
    target_inodes: &std::collections::HashSet<u64>,
) -> HashMap<u64, (u32, String)> {
    use std::fs;

    let mut result = HashMap::new();
    if target_inodes.is_empty() {
        return result;
    }

    let Ok(proc_entries) = fs::read_dir("/proc") else {
        return result;
    };

    for entry in proc_entries.flatten() {
        let fname = entry.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let fd_dir = format!("/proc/{pid}/fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        let mut comm_cache: Option<String> = None;

        for fd in fds.flatten() {
            let Ok(link) = fs::read_link(fd.path()) else {
                continue;
            };
            let Some(inode) = parse_socket_inode_link(&link.to_string_lossy()) else {
                continue;
            };
            if target_inodes.contains(&inode) && !result.contains_key(&inode) {
                let comm = comm_cache.get_or_insert_with(|| {
                    fs::read_to_string(format!("/proc/{pid}/comm"))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|_| "unknown".to_string())
                });
                result.insert(inode, (pid, comm.clone()));
                if result.len() == target_inodes.len() {
                    return result;
                }
            }
        }
    }

    result
}

/// Round floating-point values cleanly to 2 decimal places.
pub fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Round floating-point values cleanly to 1 decimal place.
pub fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}
