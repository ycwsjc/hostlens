# HostLens (`hostlens-rs`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-1.78%2B-orange.svg)](Cargo.toml)
[![CI](https://github.com/ycwsjc/hostlens/actions/workflows/ci.yml/badge.svg)](https://github.com/ycwsjc/hostlens/actions/workflows/ci.yml)

[English](README.md) · [简体中文](README_ZH.md) · [架构解析](ARCHITECTURE.md) · [安全策略](SECURITY.md)

**HostLens** 是一个基于 Rust 编写的轻量级单二进制（~8 MB）Linux 服务器性能观测与主机入侵检测工具（HIDS）。

项目最早是一套 Python + Bash 原型（v1）；**v2** 使用 Rust 将 `/proc` 采集器、`inotify` 实时文件监控、6 项入侵检测器、SQLite WAL 存储、Webhook 分发器与 React 19 控制台全部重构编译为单个纯静态 `x86_64-unknown-linux-musl` 可执行文件——零外部运行依赖（不依赖 Python、Node.js、OpenSSL、`libsqlite3.so` 或 `ps`/`ss`/`awk` 子进程），可在 **CentOS 7（内核 3.10）** 到 **Ubuntu 24.04 / Debian 12 / Alpine** 上直接落地运行。

![HostLens 系统概览](docs/images/01-overview-light.png)

## 核心功能

- **纯静态单二进制（`7.95 MB`，`0` 动态库依赖）**：`musl` 静态链接 + LTO + strip，内嵌 React 19 控制台（`rust-embed`）、SQLite WAL（`rusqlite` bundled）、纯 Rust TLS（`rustls`）与 26 条内置 YAML 规则。
- **零子进程 `/proc` 采集**：直接解析 `/proc/stat`、`/proc/meminfo`、`/proc/diskstats`、`/proc/net/{tcp,tcp6,udp,udp6}`、`/proc/[pid]/fd` 与 `statvfs`，避免在 1 核小内存主机上因高频 `fork`/`exec` 导致 CPU 抖动。
- **毫秒级 `inotify` 实时文件监控（FIM）**：对关键系统文件监听 `MODIFY / ATTRIB / DELETE / MOVE`，内核捕获 **`1 ms`**、端到端 SSE 推送 **`3.53 ms`**，不再依赖周期轮询。
- **6 项 YAML 规则驱动 HIDS 检测**：
  1. **异常登录与 SSH 爆破**（兼容 `/var/log/secure` 与 `/var/log/auth.log`）
  2. **后门用户、SSH 公钥与 Cron 持久化**（`/etc/passwd`、`/etc/shadow`、`authorized_keys`、计划任务）
  3. **反弹 Shell 与多层进程溯源链**（`/proc/net/tcp*` 套接字 inode 关联 + 递归回溯至 PID `1`）
  4. **本地提权面检测**（SUID/SGID 基线漂移 + `/etc/sudoers.d/*` `NOPASSWD: ALL`）
  5. **无文件 `(deleted)` 与伪装进程**（`/proc/[pid]/exe`、高危临时目录执行、内核线程名伪装）
  6. **关键文件完整性（SHA-256 基线）**（纯 Rust `sha2` 哈希与权限比对，支持一键恢复备份）
- **多节点 Hub + Edge Agent**：同一二进制既可作中心端（`hostlens serve`），也可作常驻仅 **`4.8 MB`** RSS 的边缘代理（`hostlens agent`）上报指标、体检结果与 `inotify` 实时事件。
- **YAML 规则热重载与 6 通道 Webhook**：支持在线查看与热重载 `rules/builtin_rules.yaml`；告警支持级别过滤与防风暴冷却，内置 **飞书、钉钉、企业微信、Discord、Telegram 与通用 JSON**。
- **安全处置边界**：10 类白名单处置动作全链路 `Command::new`（零 shell 拼接）、`fs::canonicalize` 防路径穿越、`Ipv4Addr` 严格解析、动态保护本机网卡 IP 与默认网关防自锁、`X-HostLens-Request: 1` 防 CSRF、可选 `api_token` 鉴权与前端二次确认弹窗。

## 实测对比（v1 Python/Bash vs v2 Rust）

以下数据在同一台 **1 vCPU / 2.5 GB RAM 的 CentOS Linux 7.9.2009 虚拟机**（内核 `3.10.0-1160.el7.x86_64`）上实测，对比早期 v1 原型（Python 3.6 + Flask + Gunicorn + 12 个 Bash 脚本）与 v2 Rust 单二进制：

| 指标 | v1（Python + Bash） | v2（Rust musl） | 变化 |
| --- | ---: | ---: | ---: |
| 产物与运行依赖 | `21 MB` venv + Python/Bash/`ss`/`ps` | **`7.95 MB`** 单静态 ELF（`0` `.so`） | 零外部依赖 |
| Hub 空闲内存 (RSS) | `53.6 MB`（`54,892 KB`） | **`5.6 MB`**（`5,732 KB`；活跃 `6.3–10.3 MB`） | **降低 9.6×** |
| 远程 Agent 内存 (RSS) | 不支持 | **`4.8 MB`**（`4,904 KB`） | 原生多节点 |
| 6 项全扫耗时（5 轮中位数） | `463.0 ms`（HTTP `739.9 ms`） | **`27.0 ms`**（最快 `25 ms`，HTTP `33.9 ms`） | **提速 17.1×** |
| 指标采集刷新 | `511 ms`（HTTP `610 ms`） | **`37 ms`** 稳态（HTTP `41 ms`） | **提速 13.8×** |
| 文件篡改告警延迟 (FIM) | 最高 `60,000 ms`（轮询） | **`1 ms`** 内核 / **`3.53 ms`** SSE | **提速 > 15,000×** |

<details>
<summary><strong>展开 6 项检测器分项耗时明细（干净基线 5 轮中位数）</strong></summary>

| 检测模块 | v1（Bash） | v2（Rust `/proc`） | 加速比 |
| --- | ---: | ---: | ---: |
| `01` 异常登录与 SSH 爆破 | `15.0 ms` | **`< 1 ms`**（`0 ms`） | > 15× |
| `02` 后门用户、SSH 公钥与 Cron | `15.0 ms` | **`< 1 ms`**（`0 ms`） | > 15× |
| `03` 反弹 Shell 与进程链 | `121.0 ms` | **`6.0 ms`** | 20.2× |
| `04` 本地提权风险（SUID / sudoers） | `76.0 ms` | **`16.0 ms`** | 4.8× |
| `05` 无文件与伪装进程 | `186.0 ms` | **`5.0 ms`** | 37.2× |
| `06` 关键文件完整性（SHA-256） | `62.0 ms` | **`< 1 ms`**（`0 ms`） | > 62× |
| **合计** | **`463.0 ms`** | **`27.0 ms`** | **17.1×** |

</details>

## 界面实拍

### 深色模式与多节点切换
![深色模式与多节点切换](docs/images/02-overview-dark.png)

### 入侵检测（`6/6` 全告警 + `inotify` 毫秒内核事件条）
![6/6 告警与 inotify 事件条](docs/images/04-security-attack-6of6.png)

### 5 层反弹 Shell 进程溯源链与 64 位 SHA-256 比对
![5 层进程链与 SHA-256 比对](docs/images/05-security-process-tree-sha256.png)

<details>
<summary><strong>展开更多界面：进程与网络 · YAML 规则与 Webhook · 审计日志与报告导出</strong></summary>

![进程与网络](docs/images/03-processes-network.png)
![YAML 规则与 Webhook](docs/images/06-rules-webhooks.png)
![审计与报告](docs/images/07-audit-report.png)

</details>

## 快速开始

### Linux 一键安装（自动配置 `systemd`）

```bash
curl -fsSL https://raw.githubusercontent.com/ycwsjc/hostlens/main/deploy/install.sh | sudo bash
```

自定义监听地址或部署远程边缘 Agent：

```bash
# Hub 模式（绑定非本机地址前请在 /etc/hostlens/config.yaml 配置 api_token）
sudo bash deploy/install.sh --binary ./hostlens --bind 127.0.0.1:28090

# 远程边缘 Agent 模式
sudo bash deploy/install.sh --mode agent \
  --hub https://hub.example.com:28090 \
  --token "YOUR_SHARED_API_TOKEN" \
  --node-id edge-prod-01
```

### 单二进制命令行

```bash
# 启动中心 Hub + 本地采集 + 内嵌 Web 控制台
sudo ./hostlens serve --config /etc/hostlens/config.yaml --bind 127.0.0.1:28090

# 命令行一键 6 项安全体检（表格或 JSON）
sudo ./hostlens scan
sudo ./hostlens scan --json

# 轻量级远程 Agent 模式（常驻 ~4.8 MB RSS）
sudo ./hostlens agent --hub http://hub.example.com:28090 --token "$TOKEN" --node-id app-01 --interval 15

# 隔离沙箱攻防演练（6 类威胁模拟 / 无损清理 / 8 秒 CPU 压测）
sudo ./hostlens demo simulate
sudo ./hostlens demo cleanup
sudo ./hostlens demo stress --duration 8
```

### Docker Compose（`scratch` 极小镜像 ~10–12 MB）

```bash
cp config.example.yaml deploy/config.yaml
docker compose -f deploy/docker-compose.yml up -d --build
```

## 从源码构建

```bash
# 1. 构建内嵌 React 19 前端
cd web && npm ci && npm run build && cd ..

# 2. 格式化、Clippy 与测试
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 3. 编译 x86_64 静态 musl 二进制
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc cargo build --release --target x86_64-unknown-linux-musl --bin hostlens
# Windows / macOS 交叉编译：
cargo zigbuild --release --target x86_64-unknown-linux-musl --bin hostlens
```

## 后续计划

- 面向 `>= 5.8` 内核的可选 eBPF 探针（`execve` / `connect`），旧内核保持 `/proc` + `inotify` 零依赖兼容
- Sigma 规则导入与 MITRE ATT&CK 技术编号映射
- 原生 Prometheus `/metrics` 指标导出
- `aarch64-unknown-linux-musl` 预编译产物与 mTLS Agent 传输

## 开源协议

[MIT](LICENSE)
