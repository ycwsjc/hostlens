# Security Policy

HostLens v2 (`hostlens-rs`) operates directly against host telemetry (`/proc`, `/var/log`, system configuration files) and exposes optional active remediation endpoints (firewall blocking, process termination, SUID stripping, baseline restoration). Security boundaries and fail-safe defaults are treated as first-class design invariants.

---

## Supported Versions

| Version | Supported | Notes |
| ------- | --------- | ----- |
| `2.x` (`hostlens-rs`) | Active | Pure Rust single-binary architecture |
| `1.x` (Legacy Python/Bash) | End of Life | Superseded by v2 |

---

## Security Architecture & Built-In Guardrails

### 1. Network Binding, Authentication & Brute-Force Protection
- **Loopback by default**: `config.example.yaml` binds to `127.0.0.1:28090` so a fresh installation is never accidentally exposed to untrusted networks.
- **API Token Enforcement**: When `api_token` is set to a non-empty string in `config.yaml`, every `/api/*` endpoint (except `GET /api/health` and `GET /api/auth/status`) requires either `X-API-Token: <token>` or `Authorization: Bearer <token>` (compared in constant time). Remote `hostlens agent` nodes authenticate ingest requests (`POST /api/nodes/ingest`) with the same shared token.
- **Short-Lived One-Time SSE Tickets (`v2.0.1`)**: Passing the master `api_token` via URL query string (`?token=`) is strictly forbidden to prevent credential leakage into reverse-proxy logs and browser history. Browser consoles call `POST /api/auth/sse-ticket` (header-authenticated) to mint a 256-bit cryptographically random hex ticket valid for **30 seconds** and **single use only** (bounded memory table with automatic expiry pruning), then connect via `GET /api/events/stream?ticket=<one-time-ticket>`.
- **Per-IP Authentication Brute-Force Rate Limiting (`v2.0.1`)**: Failed authentication attempts are tracked per client IP in a 60-second sliding window. Reaching **10 failures within 60 seconds** triggers `HTTP 429 Too Many Requests` with a `Retry-After` header.
- **Audit Log & Rate-Limit Anti-Spoofing (`v2.0.1`)**: `trust_proxy_headers` defaults to `false`, meaning `X-Forwarded-For` is ignored and only the real TCP peer address (`ConnectInfo<SocketAddr>`) is trusted unless explicitly deployed behind a trusted reverse proxy.
- **TLS Recommendation**: When binding to `0.0.0.0` or operating remote agents across untrusted networks, terminate TLS in front of the Hub (e.g., Nginx, Caddy, or WireGuard/Tailscale overlay).

### 2. Browser, HTTP & DoS Hardening
- **Double-Layer CSRF Mitigation (`v2.0.1`)**: Every state-mutating request (`POST`, `PUT`, `DELETE`) from the web console must include `X-HostLens-Request: 1`, and whenever an `Origin` header is present it is strictly validated to match the request `Host` (same-origin enforcement).
- **Security Headers (`v2.0.1`)**: Responses include:
  - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: SAMEORIGIN`
  - `Referrer-Policy: no-referrer`
  - `Cache-Control: no-store` (or `no-cache` + `X-Accel-Buffering: no` for SSE)
- **Request Body & Multi-Node DoS Caps (`v2.0.1`)**: Global HTTP request bodies are capped at **2 MiB** (`DefaultBodyLimit::max(2 * 1024 * 1024)`). Remote agent ingestion (`POST /api/nodes/ingest`) validates `node_id` strictly against `^[a-zA-Z0-9._-]{1,64}$` and enforces a **128 managed-node cap** to prevent unbounded table-flooding.
- **Production-Safe Demo Endpoint Gating (`v2.0.1`)**: High-risk sandbox attack simulation and stress endpoints (`POST /api/demo/{simulate,cleanup,stress}`) are **disabled by default** (`enable_demo_endpoints: false`, returning `HTTP 403 Forbidden`) and require explicit opt-in via `config.yaml` or `hostlens serve --enable-demo`.
- **Two-Step Confirmation**: Destructive remediation actions in the Web UI require explicit user confirmation via a modal dialog before issuing API calls.

### 3. Webhook SSRF Defense-in-Depth (`v2.0.1`)
- **Strict Scheme & DNS/IP Filtering**: Before dispatching any Webhook request (with HTTP redirects disabled via `redirects(0)`), HostLens validates that the URL scheme is strictly `http://` or `https://` and resolves **all** target IP addresses via `std::net::ToSocketAddrs`.
- **Private & Cloud Metadata Blocking**: Unless `allow_private_webhooks: true` is explicitly configured, HostLens rejects loopback (`127.0.0.0/8`, `::1`), RFC1918/ULA private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), link-local and cloud metadata endpoints (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), unspecified (`0.0.0.0/8`, `::`), multicast, and IPv4-mapped IPv6 bypasses (`::ffff:169.254.169.254`).

### 4. Command Execution & Input Validation
- **Zero Shell Interpolation**: Every system action (`firewall-cmd`, `iptables`, `usermod`, `chmod`) invokes OS binaries directly via `std::process::Command::new(...)` with discrete argument vectors. No `/bin/sh -c` string interpolation is used anywhere in the remediation layer.
- **Strict Allowlist**: Only 10 explicitly defined remediation actions (`block_ip`, `unblock_ip`, `kill_process`, `lock_user`, `remove_backdoor_user`, `clean_backdoor_sshkey`, `strip_suid`, `remove_demo_sudoers`, `restore_file`, `accept_baseline`) are accepted.
- **Path Traversal & Symlink Defense**: File remediation targets are validated by rejecting `..` segments, resolving canonical paths via `std::fs::canonicalize`, and verifying containment inside approved directories before performing any write or permission change.
- **IP Address Validation**: Block/unblock targets are parsed strictly with `std::net::Ipv4Addr` (rejecting CIDR injection, malformed octets, shell metacharacters, and invalid input).

### 5. Anti-Lockout, Atomic Remediation & Real-Time FIM Protections
- **Protected IPs**: HostLens dynamically enumerates all local host interface IPv4 addresses, loopback (`127.0.0.1`), default gateway addresses, and operator-configured `protected_ips`. Attempts to block any protected IP are rejected with HTTP `400` / `403`.
- **Protected Processes, Kernel Threads & Self-Protection (`v2.0.1`)**: Process termination refuses to signal PID `1`, HostLens's own PID, its ancestor PIDs, Linux kernel threads (empty `/proc/<pid>/cmdline`), and core system daemons (`sshd`, `systemd`, `rsyslogd`, `firewalld`, `dbus-daemon`).
- **Atomic SSH Key Remediation (`v2.0.1`)**: `clean_backdoor_sshkey` writes sanitized keys to a same-directory temporary file created with `0600` permissions, flushes it to disk, and atomically replaces `/root/.ssh/authorized_keys` via `rename(2)` so an interrupted write can never truncate the file or lock out SSH access.
- **Atomic-Rename-Resilient FIM (`v2.0.1`)**: Linux `inotify` watches canonical parent directories so atomic file replacements (`passwd`, `usermod`, `vim` writing temp files and calling `rename(2)`) are reliably captured without losing inode tracking.
- **Protected Users**: Account locking and deletion refuse to modify `root` or any user listed in `protected_users`.

### 6. Operational Audit Trail
- Every remediation action, configuration update, rule reload, and sandbox simulation is persisted to SQLite WAL (`audit_logs`) with timestamp, node identifier, verified remote client address, action name, target, and execution outcome.

---

## Privilege Requirements & Trust Boundaries

| Capability | Why It Is Needed | Container Equivalent |
| ---------- | ---------------- | -------------------- |
| Read `/proc/<pid>/fd` & `/proc/<pid>/exe` | Correlate reverse-shell sockets to PIDs and detect `(deleted)` fileless processes | `pid: host` + `CAP_SYS_PTRACE` |
| Read `/var/log/secure` / `/var/log/auth.log` & `/etc/shadow` | Detect SSH brute-force attempts and empty-password accounts | `CAP_DAC_READ_SEARCH` + read-only mounts |
| Linux `inotify` watches | Sub-10ms real-time File Integrity Monitoring alerts | Read access to monitored paths |
| Active firewall / user / file remediation | Optional automated or one-click incident response | `CAP_NET_ADMIN` + host filesystem access |

If you require **read-only observability without active remediation**, deploy via `deploy/docker-compose.yml` with read-only host bind mounts and omit `CAP_NET_ADMIN`.

---

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities.

1. Report privately via **GitHub Security Advisories** ("Security" tab -> "Report a vulnerability").
2. Include:
   - Affected component (`hostlens-core`, `hostlens-engine`, `hostlens-server`, `web`, or `deploy`)
   - Steps to reproduce or a minimal proof of concept
   - Expected vs. actual security boundary behavior
3. Response targets:
   - **Acknowledgement**: within 48 hours
   - **Triage & severity assessment**: within 5 business days
   - **Coordinated fix & advisory publication**: prioritized based on CVSS severity
