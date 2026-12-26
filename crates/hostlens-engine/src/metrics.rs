//! Zero-subprocess Linux `/proc` telemetry collector and pure-Rust endpoint prober.

#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use hostlens_core::models::{now_iso, now_unix};
#[cfg(not(target_os = "linux"))]
use hostlens_core::MemoryMetrics;
use hostlens_core::{
    CpuMetrics, DiskMetrics, EndpointProbe, HostInfo, HostLensConfig, MetricSnapshot,
    MonitoredEndpointConfig, NetworkMetrics, ProcessSummary, ServiceStatus,
};
#[cfg(target_os = "linux")]
use hostlens_core::{ListeningPort, PartitionInfo, TopProcess};

#[cfg(target_os = "linux")]
use crate::procfs::{
    build_uid_map, map_socket_inodes_to_pids_linux, parse_cpuinfo, parse_default_gateway,
    parse_diskstats, parse_loadavg, parse_meminfo, parse_mounts, parse_net_dev,
    parse_os_release_pretty_name, parse_proc_net_table, parse_proc_pid_stat, parse_proc_stat,
    parse_proc_status_uid, parse_proc_status_vmrss_kb, parse_uptime_secs, read_proc_cmdline_linux,
    round1, round2, CpuJiffies,
};

/// Internal cumulative counter state retained in memory between collection cycles.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct CounterState {
    uptime_secs: f64,
    cpu: CpuJiffies,
    net_rx_bytes: u64,
    net_tx_bytes: u64,
    disk_read_sectors: u64,
    disk_write_sectors: u64,
    pid_cpu_ticks: HashMap<u32, u64>,
}

/// Stateful, zero-subprocess `/proc` telemetry collector.
#[derive(Debug, Default)]
pub struct MetricsCollector {
    #[cfg(target_os = "linux")]
    prev: Option<CounterState>,
}

impl MetricsCollector {
    /// Create a new collector and seed initial kernel counters on Linux.
    pub fn new() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                prev: read_raw_counters_linux(),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self {}
        }
    }

    /// Collect a complete real-time telemetry snapshot without spawning external subprocesses.
    pub fn collect(&mut self, config: &HostLensConfig, fim_watcher_active: bool) -> MetricSnapshot {
        #[cfg(target_os = "linux")]
        {
            self.collect_linux(config, fim_watcher_active)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.collect_non_linux(config, fim_watcher_active)
        }
    }

    #[cfg(target_os = "linux")]
    fn collect_linux(
        &mut self,
        config: &HostLensConfig,
        fim_watcher_active: bool,
    ) -> MetricSnapshot {
        use std::fs;
        use std::thread;

        let t0 = Instant::now();

        let prev = match self.prev.take() {
            Some(p) => p,
            None => {
                let first = read_raw_counters_linux().unwrap_or_else(empty_counters);
                thread::sleep(Duration::from_millis(120));
                first
            }
        };

        let mut curr = read_raw_counters_linux().unwrap_or_else(empty_counters);
        let mut dt = curr.uptime_secs - prev.uptime_secs;
        if dt < 0.05 {
            thread::sleep(Duration::from_millis(120));
            curr = read_raw_counters_linux().unwrap_or_else(empty_counters);
            dt = (curr.uptime_secs - prev.uptime_secs).max(0.12);
        }

        let (usage_pct, user_pct, sys_pct, iowait_pct) =
            CpuJiffies::delta_percentages(&prev.cpu, &curr.cpu);

        let rx_kbs =
            round2(curr.net_rx_bytes.saturating_sub(prev.net_rx_bytes) as f64 / 1024.0 / dt);
        let tx_kbs =
            round2(curr.net_tx_bytes.saturating_sub(prev.net_tx_bytes) as f64 / 1024.0 / dt);
        let disk_read_kbs = round2(
            curr.disk_read_sectors
                .saturating_sub(prev.disk_read_sectors) as f64
                * 0.5
                / dt,
        );
        let disk_write_kbs = round2(
            curr.disk_write_sectors
                .saturating_sub(prev.disk_write_sectors) as f64
                * 0.5
                / dt,
        );

        let cpuinfo_text = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let (cores, model) = parse_cpuinfo(&cpuinfo_text);
        let loadavg_text = fs::read_to_string("/proc/loadavg").unwrap_or_default();
        let (load_1m, load_5m, load_15m) = parse_loadavg(&loadavg_text);

        let meminfo_text = fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let (memory, total_mem_kb) = parse_meminfo(&meminfo_text);

        let disk = collect_disk_metrics_linux(disk_read_kbs, disk_write_kbs);

        let (processes, top_processes, top_mem_processes, running_procs, new_pid_ticks) =
            collect_processes_linux(
                total_mem_kb,
                cores,
                curr.uptime_secs,
                dt,
                &prev.pid_cpu_ticks,
            );

        curr.pid_cpu_ticks = new_pid_ticks;
        self.prev = Some(curr);

        let listening_ports = collect_listening_ports_linux();
        let services = check_services_from_procs(&config.monitored_services, &running_procs);
        let hosted_endpoints = probe_endpoints(&config.monitored_endpoints);
        let host = local_host_info();
        let collector_rss_kb = current_process_rss_kb();
        let duration_ms = t0.elapsed().as_millis() as u64;

        let mut snapshot = MetricSnapshot {
            node_id: config.node_id.clone(),
            collected_at: now_iso(),
            timestamp: now_unix(),
            duration_ms,
            engine: "hostlens-rs/procfs".to_string(),
            collector_rss_kb,
            fim_watcher_active,
            host,
            cpu: CpuMetrics {
                usage_pct,
                user_pct,
                sys_pct,
                iowait_pct,
                cores,
                model,
                load_1m,
                load_5m,
                load_15m,
            },
            memory,
            disk,
            network: NetworkMetrics { rx_kbs, tx_kbs },
            processes,
            services,
            hosted_endpoints,
            top_processes,
            top_mem_processes,
            listening_ports,
            threshold_alerts: Vec::new(),
        };
        snapshot.threshold_alerts = snapshot.evaluate_thresholds(&config.thresholds);
        snapshot
    }

    #[cfg(not(target_os = "linux"))]
    fn collect_non_linux(
        &mut self,
        config: &HostLensConfig,
        fim_watcher_active: bool,
    ) -> MetricSnapshot {
        let t0 = Instant::now();
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let hosted_endpoints = probe_endpoints(&config.monitored_endpoints);
        let services = config
            .monitored_services
            .iter()
            .map(|name| ServiceStatus {
                name: name.clone(),
                status: "unsupported".to_string(),
            })
            .collect();

        let mut snapshot = MetricSnapshot {
            node_id: config.node_id.clone(),
            collected_at: now_iso(),
            timestamp: now_unix(),
            duration_ms: t0.elapsed().as_millis() as u64,
            engine: "hostlens-rs/procfs-stub".to_string(),
            collector_rss_kb: current_process_rss_kb(),
            fim_watcher_active,
            host: local_host_info(),
            cpu: CpuMetrics {
                cores,
                model: format!("{} CPU", std::env::consts::ARCH),
                ..CpuMetrics::default()
            },
            memory: MemoryMetrics::default(),
            disk: DiskMetrics::default(),
            network: NetworkMetrics::default(),
            processes: ProcessSummary::default(),
            services,
            hosted_endpoints,
            top_processes: Vec::new(),
            top_mem_processes: Vec::new(),
            listening_ports: Vec::new(),
            threshold_alerts: Vec::new(),
        };
        snapshot.threshold_alerts = snapshot.evaluate_thresholds(&config.thresholds);
        snapshot
    }
}

/// Read the current HostLens process resident set size (RSS) in kilobytes.
pub fn current_process_rss_kb() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            if let Some(kb) = parse_proc_status_vmrss_kb(&status) {
                return kb;
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Collect local host metadata (hostname, primary IP, OS release, kernel, architecture, uptime).
pub fn local_host_info() -> HostInfo {
    #[cfg(target_os = "linux")]
    {
        use std::fs;

        let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "linux-host".to_string());

        let kernel = fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());

        let os = fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|s| parse_os_release_pretty_name(&s))
            .or_else(|| {
                fs::read_to_string("/etc/redhat-release")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| format!("Linux {kernel}"));

        let uptime_sec = fs::read_to_string("/proc/uptime")
            .map(|s| parse_uptime_secs(&s) as u64)
            .unwrap_or(0);

        let ip = detect_primary_ip_linux();

        HostInfo {
            hostname,
            ip,
            os,
            kernel,
            arch: std::env::consts::ARCH.to_string(),
            uptime_sec,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let hostname = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "local-dev".to_string());
        HostInfo {
            hostname,
            ip: "127.0.0.1".to_string(),
            os: std::env::consts::OS.to_string(),
            kernel: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            uptime_sec: 0,
        }
    }
}

/// Enumerate all non-loopback local network interface IP addresses via `libc::getifaddrs`.
pub fn local_non_loopback_ips() -> Vec<IpAddr> {
    #[cfg(target_os = "linux")]
    {
        let mut addrs = Vec::new();
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: `getifaddrs` populates `ifap`, which we free via `freeifaddrs` before returning.
        let rc = unsafe { libc::getifaddrs(&mut ifap) };
        if rc != 0 || ifap.is_null() {
            return addrs;
        }

        let mut cur = ifap;
        while !cur.is_null() {
            // SAFETY: `cur` points to a valid node in the linked list owned by `ifap`.
            let ifa = unsafe { &*cur };
            let is_loopback = (ifa.ifa_flags as i32 & libc::IFF_LOOPBACK) != 0;
            if !is_loopback && !ifa.ifa_addr.is_null() {
                // SAFETY: `ifa_addr` is non-null and its family determines its concrete sockaddr layout.
                let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
                if family == libc::AF_INET {
                    let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        addrs.push(IpAddr::V4(ip));
                    }
                } else if family == libc::AF_INET6 {
                    let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                    let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        addrs.push(IpAddr::V6(ip));
                    }
                }
            }
            cur = ifa.ifa_next;
        }

        // SAFETY: `ifap` was returned by `getifaddrs`.
        unsafe { libc::freeifaddrs(ifap) };
        addrs.sort();
        addrs.dedup();
        addrs
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

/// Read the default IPv4 gateway directly from `/proc/net/route`.
pub fn default_gateway_ip() -> Option<Ipv4Addr> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/net/route").ok()?;
        parse_default_gateway(&text)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Probe configured HTTP/HTTPS endpoints in pure Rust (`ureq` + `rustls`, no proxy, short timeout).
pub fn probe_endpoints(endpoints: &[MonitoredEndpointConfig]) -> Vec<EndpointProbe> {
    endpoints
        .iter()
        .map(|ep| {
            let timeout = Duration::from_millis(ep.timeout_ms.clamp(200, 10_000));
            let agent = ureq::AgentBuilder::new()
                .timeout_connect(timeout)
                .timeout_read(timeout)
                .timeout(timeout)
                .try_proxy_from_env(false)
                .build();

            let t0 = Instant::now();
            let (http_code, healthy) = match agent.get(&ep.url).call() {
                Ok(resp) => {
                    let code = resp.status();
                    (code, (200..500).contains(&code))
                }
                Err(ureq::Error::Status(code, _)) => (code, (200..500).contains(&code)),
                Err(_) => (0, false),
            };
            let latency_ms = t0.elapsed().as_millis() as u64;

            EndpointProbe {
                name: ep.name.clone(),
                url: ep.url.clone(),
                http_code,
                latency_ms,
                healthy,
            }
        })
        .collect()
}

/// Pure service-status matcher against observed `(comm, cmdline)` pairs from `/proc`.
pub fn check_services_from_procs(
    monitored_services: &[String],
    running_procs: &[(String, String)],
) -> Vec<ServiceStatus> {
    monitored_services
        .iter()
        .map(|svc| {
            let svc_lower = svc.trim().to_ascii_lowercase();
            let active = running_procs.iter().any(|(comm, cmdline)| {
                let c = comm.to_ascii_lowercase();
                let cmd = cmdline.to_ascii_lowercase();
                match svc_lower.as_str() {
                    "sshd" | "ssh" => c == "sshd",
                    "firewalld" => c == "firewalld" || cmd.contains("firewalld"),
                    "crond" | "cron" => c == "crond" || c == "cron",
                    "rsyslog" | "rsyslogd" => c == "rsyslogd",
                    "auditd" => c == "auditd",
                    "httpd" | "apache2" => c == "httpd" || c == "apache2",
                    "nginx" => c == "nginx",
                    "docker" | "dockerd" => c == "dockerd",
                    other => {
                        c == other || c == format!("{other}d") || cmd.contains(&format!("/{other}"))
                    }
                }
            });
            ServiceStatus {
                name: svc.clone(),
                status: if active {
                    "active".to_string()
                } else {
                    "inactive".to_string()
                },
            }
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn empty_counters() -> CounterState {
    CounterState {
        uptime_secs: 0.0,
        cpu: CpuJiffies::default(),
        net_rx_bytes: 0,
        net_tx_bytes: 0,
        disk_read_sectors: 0,
        disk_write_sectors: 0,
        pid_cpu_ticks: HashMap::new(),
    }
}

#[cfg(target_os = "linux")]
fn read_raw_counters_linux() -> Option<CounterState> {
    use std::fs;

    let uptime_secs = parse_uptime_secs(&fs::read_to_string("/proc/uptime").ok()?);
    let cpu = parse_proc_stat(&fs::read_to_string("/proc/stat").ok()?)?;
    let (net_rx_bytes, net_tx_bytes) = fs::read_to_string("/proc/net/dev")
        .map(|s| parse_net_dev(&s))
        .unwrap_or((0, 0));
    let (disk_read_sectors, disk_write_sectors) = fs::read_to_string("/proc/diskstats")
        .map(|s| parse_diskstats(&s))
        .unwrap_or((0, 0));

    Some(CounterState {
        uptime_secs,
        cpu,
        net_rx_bytes,
        net_tx_bytes,
        disk_read_sectors,
        disk_write_sectors,
        pid_cpu_ticks: HashMap::new(),
    })
}

#[cfg(target_os = "linux")]
fn detect_primary_ip_linux() -> String {
    use std::net::UdpSocket;

    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("1.1.1.1:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                if !local.ip().is_loopback() && !local.ip().is_unspecified() {
                    return local.ip().to_string();
                }
            }
        }
    }

    for ip in local_non_loopback_ips() {
        if let IpAddr::V4(v4) = ip {
            return v4.to_string();
        }
    }
    "127.0.0.1".to_string()
}

#[cfg(target_os = "linux")]
fn collect_disk_metrics_linux(read_kbs: f64, write_kbs: f64) -> DiskMetrics {
    use std::ffi::CString;
    use std::fs;

    let mounts_text = fs::read_to_string("/proc/mounts").unwrap_or_default();
    let mounts = parse_mounts(&mounts_text);
    let mut partitions = Vec::new();
    let mut root_info: Option<PartitionInfo> = None;

    for m in mounts {
        let Ok(c_path) = CString::new(m.mount_point.as_str()) else {
            continue;
        };
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is a valid NUL-terminated string and `st` is writable.
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
        if rc != 0 {
            continue;
        }
        let block_size = if st.f_frsize > 0 {
            st.f_frsize as u64
        } else {
            st.f_bsize as u64
        };
        let total_bytes = (st.f_blocks as u64).saturating_mul(block_size);
        if total_bytes == 0 {
            continue;
        }
        let free_bytes = (st.f_bfree as u64).saturating_mul(block_size);
        let avail_bytes = (st.f_bavail as u64).saturating_mul(block_size);
        let used_bytes = total_bytes.saturating_sub(free_bytes);

        let denom = used_bytes.saturating_add(avail_bytes);
        let used_pct = if denom > 0 {
            round1((used_bytes as f64 * 100.0 / denom as f64).clamp(0.0, 100.0))
        } else {
            round1((used_bytes as f64 * 100.0 / total_bytes as f64).clamp(0.0, 100.0))
        };

        let gb = 1024.0 * 1024.0 * 1024.0;
        let part = PartitionInfo {
            device: m.device,
            mount: m.mount_point.clone(),
            fs_type: m.fs_type,
            total_gb: round2(total_bytes as f64 / gb),
            used_gb: round2(used_bytes as f64 / gb),
            avail_gb: round2(avail_bytes as f64 / gb),
            used_pct,
        };
        if m.mount_point == "/" {
            root_info = Some(part.clone());
        }
        partitions.push(part);
    }

    let root = root_info
        .or_else(|| partitions.first().cloned())
        .unwrap_or_default();

    DiskMetrics {
        root_total_gb: root.total_gb,
        root_used_gb: root.used_gb,
        root_avail_gb: root.avail_gb,
        root_used_pct: root.used_pct,
        read_kbs,
        write_kbs,
        partitions,
    }
}

#[cfg(target_os = "linux")]
type ProcScanTuple = (
    ProcessSummary,
    Vec<TopProcess>,
    Vec<TopProcess>,
    Vec<(String, String)>,
    HashMap<u32, u64>,
);

#[cfg(target_os = "linux")]
fn collect_processes_linux(
    total_mem_kb: u64,
    cores: usize,
    uptime_secs: f64,
    dt_secs: f64,
    prev_pid_ticks: &HashMap<u32, u64>,
) -> ProcScanTuple {
    use std::fs;

    let passwd_text = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let uid_map = build_uid_map(&passwd_text);

    // SAFETY: standard POSIX sysconf queries with valid constants.
    let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as f64;
    let page_size_kb = (unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64) / 1024;
    let max_cpu_pct = (cores.max(1) as f64) * 100.0;

    let mut summary = ProcessSummary::default();
    let mut all_procs = Vec::with_capacity(256);
    let mut running_procs = Vec::with_capacity(256);
    let mut new_ticks = HashMap::with_capacity(256);

    let Ok(entries) = fs::read_dir("/proc") else {
        return (summary, Vec::new(), Vec::new(), running_procs, new_ticks);
    };

    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };

        let Ok(stat_text) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let Some(stat) = parse_proc_pid_stat(&stat_text) else {
            continue;
        };

        summary.total += 1;
        match stat.state {
            'R' => summary.running += 1,
            'S' | 'D' | 'I' => summary.sleeping += 1,
            'T' | 't' => summary.stopped += 1,
            'Z' => summary.zombie += 1,
            _ => summary.sleeping += 1,
        }

        let proc_ticks = stat.utime.saturating_add(stat.stime);
        new_ticks.insert(pid, proc_ticks);

        let cpu_pct = if let Some(&prev_ticks) = prev_pid_ticks.get(&pid) {
            let delta = proc_ticks.saturating_sub(prev_ticks) as f64;
            let raw = (delta / (dt_secs.max(0.05) * clk_tck)) * 100.0;
            round1(raw.clamp(0.0, max_cpu_pct))
        } else {
            let proc_age = (uptime_secs - (stat.starttime as f64 / clk_tck)).max(0.1);
            let raw = ((proc_ticks as f64 / clk_tck) / proc_age) * 100.0;
            round1(raw.clamp(0.0, max_cpu_pct))
        };

        let rss_kb = stat.rss_pages.saturating_mul(page_size_kb);
        let mem_pct = if total_mem_kb > 0 {
            round1((rss_kb as f64 * 100.0 / total_mem_kb as f64).clamp(0.0, 100.0))
        } else {
            0.0
        };

        let status_text = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let user = parse_proc_status_uid(&status_text)
            .map(|uid| {
                uid_map
                    .get(&uid)
                    .cloned()
                    .unwrap_or_else(|| format!("uid:{uid}"))
            })
            .unwrap_or_else(|| "unknown".to_string());

        let full_cmd = read_proc_cmdline_linux(pid).unwrap_or_else(|| format!("[{}]", stat.comm));
        running_procs.push((stat.comm.clone(), full_cmd.clone()));

        let command = truncate_str(&full_cmd, 120);
        all_procs.push(TopProcess {
            pid,
            user,
            cpu_pct,
            mem_pct,
            rss_kb,
            comm: stat.comm,
            command,
        });
    }

    let mut top_cpu = all_procs.clone();
    top_cpu.sort_by(|a, b| {
        b.cpu_pct
            .total_cmp(&a.cpu_pct)
            .then_with(|| b.mem_pct.total_cmp(&a.mem_pct))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    top_cpu.truncate(8);

    let mut top_mem = all_procs;
    top_mem.sort_by(|a, b| {
        b.mem_pct
            .total_cmp(&a.mem_pct)
            .then_with(|| b.rss_kb.cmp(&a.rss_kb))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    top_mem.truncate(8);

    (summary, top_cpu, top_mem, running_procs, new_ticks)
}

#[cfg(target_os = "linux")]
fn collect_listening_ports_linux() -> Vec<ListeningPort> {
    use std::collections::HashSet;
    use std::fs;

    let tables = [
        ("/proc/net/tcp", "tcp", false, true),
        ("/proc/net/tcp6", "tcp6", true, true),
        ("/proc/net/udp", "udp", false, false),
        ("/proc/net/udp6", "udp6", true, false),
    ];

    let mut listening = Vec::new();
    let mut inodes = HashSet::new();

    for (path, proto, is_ipv6, is_tcp) in tables {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for sock in parse_proc_net_table(&content, proto, is_ipv6) {
            let is_listen = if is_tcp {
                sock.state == 0x0A
            } else {
                sock.state == 0x07 && sock.local_port > 0 && sock.remote_port == 0
            };
            if is_listen {
                if sock.inode > 0 {
                    inodes.insert(sock.inode);
                }
                listening.push(sock);
            }
        }
    }

    let inode_map = map_socket_inodes_to_pids_linux(&inodes);
    let mut seen = HashSet::new();
    let mut tcp_ports = Vec::new();
    let mut udp_ports = Vec::new();

    for sock in listening {
        let (pid, process) = inode_map
            .get(&sock.inode)
            .cloned()
            .unwrap_or_else(|| (0, "unknown".to_string()));
        let display_proto = if sock.proto.starts_with("tcp") {
            "tcp"
        } else {
            "udp"
        };
        let key = (display_proto, sock.local_port, process.clone());
        if !seen.insert(key) {
            continue;
        }
        let item = ListeningPort {
            proto: sock.proto.clone(),
            local_addr: sock.local_addr_string(),
            port: sock.local_port,
            process,
            pid,
        };
        if display_proto == "tcp" {
            tcp_ports.push(item);
        } else {
            udp_ports.push(item);
        }
    }

    tcp_ports.sort_by_key(|p| (p.port, p.pid));
    udp_ports.sort_by_key(|p| (p.port, p.pid));
    tcp_ports.extend(udp_ports);
    tcp_ports.truncate(24);
    tcp_ports
}

#[cfg(target_os = "linux")]
fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        let cut: String = collected
            .chars()
            .take(max_chars.saturating_sub(3))
            .collect();
        format!("{cut}...")
    } else {
        collected
    }
}
