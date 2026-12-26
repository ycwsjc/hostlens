# HostLens v2 Architecture

HostLens v2 (`hostlens-rs`) is a single-binary, zero-runtime-dependency Linux observability and Host Intrusion Detection System (HIDS) written in Rust. It replaces shell-script and Python-interpreter pipelines with direct Linux kernel virtual filesystem parsing (`/proc`, `/proc/net`), kernel `inotify` file integrity events, embedded SQLite WAL storage, and an embedded React 19 management console.

---

## High-Level System Architecture

```mermaid
flowchart TB
    subgraph Remote["Remote Linux Nodes (Optional Agent Mode)"]
        A1["hostlens agent<br/>/proc + inotify + 6 HIDS Detectors"]
    end

    subgraph Hub["HostLens Hub + Local Node (Single Static ELF Binary)"]
        CLI["Clap CLI<br/>serve | agent | scan | demo"]
        Engine["hostlens-engine<br/>Zero-Subprocess /proc Collector<br/>6 YAML-Driven HIDS Detectors<br/>Linux inotify FIM Watcher<br/>Allowlisted Remediation"]
        Rules["hostlens-core<br/>Shared Models & Config<br/>YAML Rule Engine + Hot Reload"]
        Server["hostlens-server (Axum + Tokio)<br/>REST API + CSRF/Token Middleware<br/>Native SSE Event Broadcaster"]
        DB["SQLite (rusqlite bundled)<br/>WAL Mode · Multi-Node History<br/>Scans · Audit Logs · Settings"]
        Web["Embedded SPA (rust-embed)<br/>React 19 + TS + ECharts + Astryx"]
        Hooks["Webhook Dispatcher (ureq + rustls)<br/>Feishu · DingTalk · WeCom<br/>Discord · Telegram · Generic JSON"]
    end

    Browser["Operator Browser<br/>Web Console + Live SSE"]
    LinuxKernel["Linux Kernel<br/>/proc · /proc/net · statvfs · inotify · /var/log"]

    CLI --> Engine
    CLI --> Server
    Engine <--> LinuxKernel
    Engine --> Rules
    Server --> Engine
    Server --> Rules
    Server <--> DB
    Server --> Web
    Server --> Hooks
    A1 -- "POST /api/nodes/ingest<br/>(X-API-Token)" --> Server
    Browser <--> |"HTTP REST + SSE /api/events/stream"| Server
```

---

## Crate & Workspace Layout

```text
hostlens-rs/
├── Cargo.toml                      # Workspace manifest & LTO/strip release profile
├── config.example.yaml             # Annotated configuration template
├── rules/
│   └── builtin_rules.yaml          # Hot-reloadable YAML HIDS detection rules
├── crates/
│   ├── hostlens-core/              # Platform-agnostic models, YAML config & rule engine
│   ├── hostlens-engine/            # Pure-Rust Linux /proc metrics, inotify FIM, 6 HIDS detectors, remediation & sandbox
│   └── hostlens-server/            # CLI, Axum API, SQLite WAL store, SSE hub, rust-embed UI, webhooks
├── web/                            # React 19 + TypeScript + Vite console (compiled to web/dist/)
└── deploy/                         # install.sh, hostlens.service, multi-stage Dockerfile, docker-compose.yml
```

| Layer | Responsibility | Key Dependencies |
| ----- | -------------- | ---------------- |
| `hostlens-core` | Shared API contracts, `HostLensConfig`, `RuleSet` regex compiler & mtime hot-reloader | `serde`, `serde_yaml`, `regex`, `chrono` |
| `hostlens-engine` | Zero-subprocess `/proc` & `/proc/net` telemetry, `inotify` real-time FIM, 6 HIDS detectors, safe remediation, isolated attack sandbox | `libc`, `notify`, `sha2`, `hex`, `ureq` |
| `hostlens-server` | Unified binary (`serve`, `agent`, `scan`, `demo`), Axum router, CSRF/Token middleware, SQLite WAL persistence, SSE broadcast, multi-channel webhooks | `axum`, `tokio`, `clap`, `rusqlite` (`bundled`), `rust-embed`, `ureq` (`rustls`) |
| `web` | 5-view enterprise console with multi-node switcher, live SSE updates, rule viewer, webhook editor, and paginated audit log | React 19, TypeScript, Vite, ECharts, Astryx |

---

## Core Technical Design

### 1. Zero-Subprocess `/proc` & `/proc/net` Telemetry

Traditional Linux monitoring agents spawn external utilities (`ps`, `ss`, `df`, `top`, `awk`, `sha256sum`) on every polling tick. On constrained single-vCPU hosts, repeated `fork`/`exec` overhead causes measurable CPU spikes and latency jitter.

HostLens v2 eliminates subprocess spawning from the entire metrics and detection hot path:

- **CPU & Load**: Reads `/proc/stat` directly and maintains prior jiffies counters in memory to compute `usage_pct`, `user_pct`, `sys_pct`, and `iowait_pct` deltas without sleeping or forking `vmstat`.
- **Memory & Uptime**: Parses `/proc/meminfo`, `/proc/loadavg`, and `/proc/uptime` directly in Rust.
- **Disk & Network Throughput**: Computes sector and byte rate deltas (KB/s) from `/proc/diskstats` and `/proc/net/dev`; queries mount capacities via `/proc/mounts` + `libc::statvfs` instead of invoking `df`.
- **Single-Pass Process Enumeration**: Iterates `/proc/[pid]` once to read `stat`, `status`, `cmdline`, and `statm`, simultaneously producing process state counts, **Top 8 CPU**, and **Top 8 Memory** process rankings without invoking `ps`.
- **Native Socket-to-PID Correlation**: Parses hex endpoints and socket inodes from `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, and `/proc/net/udp6`, then maps `socket:[inode]` symlinks under `/proc/[pid]/fd` to construct both the listening-port table and active reverse-shell TCP connections without invoking `ss`.

### 2. Real-Time Kernel `inotify` File Integrity Monitoring

```mermaid
sequenceDiagram
    participant Attacker as Process / Config Change
    participant Kernel as Linux Kernel (inotify)
    participant FIM as hostlens-engine (fim_watcher)
    participant Hub as hostlens-server (broadcast::Sender)
    participant UI as Web Console (EventSource SSE)
    participant Hook as Webhook Dispatcher

    Attacker->>Kernel: write() / chmod() / unlink() on watched path
    Kernel->>FIM: inotify event (MODIFY / ATTRIB / DELETE / MOVE)
    FIM->>FIM: Compute SHA-256 via pure-Rust sha2 & diff vs baseline (< 5 ms)
    FIM->>Hub: Emit FimRealtimeEvent (path, event_type, old_sha256, new_sha256, latency_ms)
    Hub->>UI: SSE event: fim_realtime_alert
    Hub->>Hook: Dispatch alert (if severity & cooldown match)
```

Instead of waiting up to 60 seconds for a periodic hash sweep, `fim_watcher` subscribes to Linux `inotify` descriptors for configured `fim_paths` and sandbox-protected files. Any modification triggers an immediate pure-Rust SHA-256 computation and pushes a `fim_realtime_alert` event over SSE with sub-10ms detection latency.

### 3. Six YAML-Driven HIDS Detectors

All pattern-based rules are loaded from `rules/builtin_rules.yaml` and hot-reloaded on file modification (`POST /api/rules/reload` or automatic mtime check):

1. **`01_abnormal_login`**: Cross-distro SSH authentication parser supporting both RHEL/CentOS (`/var/log/secure`) and Debian/Ubuntu (`/var/log/auth.log`), flagging brute-force source IPs above threshold while tracking recent successful remote logins.
2. **`02_backdoor_users`**: Parses `/etc/passwd`, `/etc/shadow`, `/root/.ssh/authorized_keys`, `/etc/crontab`, `/etc/cron.d/*`, and `/var/spool/cron/*` to catch unauthorized UID `0` accounts, empty password hashes, suspicious SSH keys, and malicious cron persistence patterns.
3. **`03_reverse_shell`**: Correlates active `ESTABLISHED` / `SYN_SENT` IPv4/IPv6 TCP socket inodes from `/proc/net/tcp*` against `/proc/[pid]/fd/{0,1,2}` redirects (avoiding UNIX domain socket false positives), applies YAML payload regexes, and recursively walks `/proc/[pid]/stat` PPID links up to PID `1` to build a full multi-hop `ProcessNode` lineage tree.
4. **`04_privilege_escalation`**: Compares discovered SUID/SGID binaries against a persisted clean baseline and inspects `/etc/sudoers.d/*` for dangerous `NOPASSWD: ALL` rules.
5. **`05_malicious_processes`**: Flags fileless user-space processes whose `/proc/[pid]/exe` resolves to `(deleted)`, executables launched from high-risk temporary directories, and processes masquerading as kernel worker threads (`[kworker/...]`) with non-zero parent PIDs or user-space memory maps.
6. **`06_file_integrity`**: Pure-Rust `sha2::Sha256` hash and POSIX mode verification across monitored system and sandbox files, with backup-based one-click restoration.

### 4. Multi-Node Hub & Agent Topology

The same `hostlens` static binary serves both roles:

- **Hub Mode (`hostlens serve`)**: Runs the local engine, SQLite WAL store, Axum REST/SSE API, embedded React UI, and webhook dispatcher, while accepting remote telemetry at `POST /api/nodes/ingest`.
- **Agent Mode (`hostlens agent`)**: Runs only the lightweight collector, HIDS detectors, and `inotify` watcher without binding an HTTP port or maintaining a database, pushing signed payloads (`X-API-Token`) to the Hub on a configurable interval.

### 5. Single-Binary Portability (`x86_64-unknown-linux-musl`)

By bundling SQLite (`rusqlite` with `bundled`), using pure-Rust TLS (`rustls` via `ureq`, zero OpenSSL dependency), embedding compiled frontend assets (`rust-embed`), and linking statically against musl (`lto = true`, `strip = true`), the release artifact runs identically on CentOS 7 (kernel `3.10`, glibc `2.17`) through modern Ubuntu 24.04 / Debian 12 / Alpine Linux with zero host runtime dependencies.
