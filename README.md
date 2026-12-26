# HostLens (`hostlens-rs`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.78%2B-orange.svg)](Cargo.toml)
[![CI](https://github.com/ycwsjc/hostlens/actions/workflows/ci.yml/badge.svg)](https://github.com/ycwsjc/hostlens/actions/workflows/ci.yml)

[English](README.md) · [简体中文](README_ZH.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md)

**HostLens** is a single-binary (~8 MB) Linux observability and host intrusion detection tool (HIDS) written in Rust.

It started as a Python + Bash server monitoring prototype (v1). **v2** rewrites the `/proc` collector, `inotify` file integrity monitor, 6 HIDS detectors, SQLite WAL store, webhook dispatcher, and embedded React 19 UI into one static `x86_64-unknown-linux-musl` binary — zero runtime dependencies (no Python, Node.js, OpenSSL, `libsqlite3.so`, or `ps`/`ss`/`awk` subprocesses), running cleanly from **CentOS 7 (kernel 3.10)** to **Ubuntu 24.04 / Debian 12 / Alpine**.

![HostLens System Overview](docs/images/01-overview-light.png)

## What It Does

- **Single static binary (`7.95 MB`, `0` `.so` deps)**: Linked against `musl` with LTO + strip. Embeds the React 19 web console (`rust-embed`), bundled SQLite WAL (`rusqlite`), `rustls`, and 26 YAML rules.
- **Zero-subprocess `/proc` telemetry**: Reads `/proc/stat`, `/proc/meminfo`, `/proc/diskstats`, `/proc/net/{tcp,tcp6,udp,udp6}`, `/proc/[pid]/fd`, and `statvfs` directly in Rust to avoid `fork`/`exec` spikes on small 1-vCPU hosts.
- **Real-time `inotify` FIM**: Watches critical system files and pushes `MODIFY / ATTRIB / DELETE / MOVE` alerts over SSE in **`1 ms`** (kernel capture) / **`3.53 ms`** end-to-end instead of waiting for periodic polling.
- **6 YAML-driven HIDS detectors**:
  1. **SSH brute-force & abnormal logins** (`/var/log/secure` & `/var/log/auth.log`)
  2. **Backdoor users, SSH keys & cron persistence** (`/etc/passwd`, `/etc/shadow`, `authorized_keys`, cron)
  3. **Reverse shells & process lineage** (`/proc/net/tcp*` socket inode correlation + parent walk to PID `1`)
  4. **Local privilege escalation** (SUID/SGID baseline drift + `/etc/sudoers.d/*` `NOPASSWD: ALL`)
  5. **Fileless `(deleted)` & masqueraded processes** (`/proc/[pid]/exe`, high-risk temp dirs, kernel-thread spoofing)
  6. **SHA-256 file integrity** (pure-Rust `sha2` baseline & permission diff + backup restore)
- **Multi-node Hub & Agent**: Run the same binary as a Hub (`hostlens serve`) or a **`4.8 MB` RSS** edge Agent (`hostlens agent`) reporting telemetry, scans, and `inotify` alerts over HTTP(S).
- **Hot-reloadable YAML rules & 6-channel webhooks**: Edit `rules/builtin_rules.yaml` without restarting; dispatch severity-filtered, cooldown-throttled alerts to **Feishu, DingTalk, WeCom, Discord, Telegram, or Generic JSON**.
- **Safe remediation boundaries**: 10 allowlisted actions executed via `Command::new` (no shell interpolation), canonical path checks, strict `Ipv4Addr` parsing, dynamic local-NIC/gateway anti-lockout, CSRF header enforcement, optional `api_token` auth, and UI confirmation dialogs.

## Benchmarks (v1 Python/Bash vs v2 Rust)

Measured on the same **1-vCPU / 2.5 GB RAM CentOS Linux 7.9.2009 VM** (`kernel 3.10.0-1160.el7.x86_64`), comparing the original v1 prototype (Python 3.6 + Flask + Gunicorn + 12 Bash scripts) against v2 (`hostlens-rs` static musl binary):

| Metric | v1 (Python + Bash) | v2 (Rust musl) | Delta |
| --- | ---: | ---: | ---: |
| Artifact & runtime deps | `21 MB` venv + Python/Bash/`ss`/`ps` | **`7.95 MB`** static ELF (`0` `.so`) | Zero runtime deps |
| Hub idle memory (RSS) | `53.6 MB` (`54,892 KB`) | **`5.6 MB`** (`5,732 KB`; `6.3–10.3 MB` active) | **9.6× lower** |
| Remote Agent RSS | N/A | **`4.8 MB`** (`4,904 KB`) | Multi-node |
| 6-module full scan (5-run median) | `463.0 ms` (HTTP `739.9 ms`) | **`27.0 ms`** (min `25 ms`, HTTP `33.9 ms`) | **17.1× faster** |
| Metrics refresh | `511 ms` (HTTP `610 ms`) | **`37 ms`** steady (HTTP `41 ms`) | **13.8× faster** |
| File tamper latency (FIM) | up to `60,000 ms` (polling) | **`1 ms`** kernel / **`3.53 ms`** SSE | **> 15,000× faster** |

<details>
<summary><strong>Per-detector clean scan breakdown (5-run median)</strong></summary>

| Detector | v1 (Bash) | v2 (Rust `/proc`) | Speedup |
| --- | ---: | ---: | ---: |
| `01` Abnormal Login & SSH Brute-Force | `15.0 ms` | **`< 1 ms`** (`0 ms`) | > 15× |
| `02` Backdoor Users, SSH Keys & Cron | `15.0 ms` | **`< 1 ms`** (`0 ms`) | > 15× |
| `03` Reverse Shell & Process Tree | `121.0 ms` | **`6.0 ms`** | 20.2× |
| `04` Privilege Escalation (SUID / sudoers) | `76.0 ms` | **`16.0 ms`** | 4.8× |
| `05` Fileless / Masqueraded Processes | `186.0 ms` | **`5.0 ms`** | 37.2× |
| `06` File Integrity (SHA-256) | `62.0 ms` | **`< 1 ms`** (`0 ms`) | > 62× |
| **Total** | **`463.0 ms`** | **`27.0 ms`** | **17.1×** |

</details>

## Screenshots

### Dark Mode & Multi-Node Switcher
![Dark Mode and Multi-Node Switcher](docs/images/02-overview-dark.png)

### Intrusion Detection (`6/6` Live Alerts + `inotify` Kernel Banner)
![6/6 HIDS Alerts and inotify Banner](docs/images/04-security-attack-6of6.png)

### 5-Layer Reverse-Shell Lineage & 64-Char SHA-256 Diff
![5-Layer Process Lineage and SHA-256 Diff](docs/images/05-security-process-tree-sha256.png)

<details>
<summary><strong>More views: Processes &amp; Network · YAML Rules &amp; Webhooks · Audit &amp; Markdown Report</strong></summary>

![Processes and Network](docs/images/03-processes-network.png)
![YAML Rules and Webhooks](docs/images/06-rules-webhooks.png)
![Audit and Markdown Report](docs/images/07-audit-report.png)

</details>

## Quick Start

### Install on Linux (`systemd`)

```bash
curl -fsSL https://raw.githubusercontent.com/ycwsjc/hostlens/main/deploy/install.sh | sudo bash
```

Or deploy with a custom bind address / remote Agent mode:

```bash
# Hub mode (set api_token in /etc/hostlens/config.yaml before binding non-loopback interfaces)
sudo bash deploy/install.sh --binary ./hostlens --bind 127.0.0.1:28090

# Remote edge Agent mode
sudo bash deploy/install.sh --mode agent \
  --hub https://hub.example.com:28090 \
  --token "YOUR_SHARED_API_TOKEN" \
  --node-id edge-prod-01
```

### Single-Binary CLI

```bash
# Start Hub + local monitor + embedded web UI
sudo ./hostlens serve --config /etc/hostlens/config.yaml --bind 127.0.0.1:28090

# One-shot CLI security audit (table or JSON)
sudo ./hostlens scan
sudo ./hostlens scan --json

# Run as a ~4.8 MB RSS remote Agent
sudo ./hostlens agent --hub http://hub.example.com:28090 --token "$TOKEN" --node-id app-01 --interval 15

# Safe sandbox drill (simulate 6 threats, cleanup, or 8s CPU wave)
sudo ./hostlens demo simulate
sudo ./hostlens demo cleanup
sudo ./hostlens demo stress --duration 8
```

### Docker Compose (`scratch` image ~10–12 MB)

```bash
cp config.example.yaml deploy/config.yaml
docker compose -f deploy/docker-compose.yml up -d --build
```

## Build from Source

```bash
# 1. Build embedded React 19 UI
cd web && npm ci && npm run build && cd ..

# 2. Format, lint, and run tests
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 3. Build static x86_64 musl binary
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --target x86_64-unknown-linux-musl --bin hostlens
# Or cross-compile from Windows/macOS via cargo-zigbuild:
cargo zigbuild --release --target x86_64-unknown-linux-musl --bin hostlens
```

## Planned

- Optional Linux eBPF probes (`execve` / `connect`) on kernel `>= 5.8` while keeping `/proc` + `inotify` fallback for legacy kernels
- Sigma rule import & MITRE ATT&CK technique tags
- Prometheus `/metrics` endpoint
- Prebuilt `aarch64-unknown-linux-musl` binaries and mTLS Agent transport

## License

[MIT](LICENSE)
