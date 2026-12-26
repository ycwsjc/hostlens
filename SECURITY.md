# Security Policy

HostLens reads host telemetry (`/proc`, `/var/log`, system config files) and optionally runs allowlisted remediation actions (firewall blocking, process kill, SUID stripping, baseline restore). Keep the following defaults and boundaries in mind when deploying.

## Built-In Guardrails

- **Loopback by default**: `config.example.yaml` binds to `127.0.0.1:28090`. If you expose the service beyond localhost, set a strong `api_token` and put TLS (Nginx, Caddy, or a private overlay network) in front of it.
- **API token & CSRF**: When `api_token` is configured, every `/api/*` endpoint (except `/api/health` and `/api/auth/status`) requires `X-API-Token` or `Authorization: Bearer`. All state-changing browser requests require `X-HostLens-Request: 1`, and `/api/*` responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.
- **Zero shell interpolation**: All 10 allowlisted remediation actions invoke OS binaries via `std::process::Command::new(...)` with argument arrays — never `/bin/sh -c`.
- **Input & anti-lockout validation**: File targets reject `..` segments and resolve canonical paths via `std::fs::canonicalize`; IPs are parsed with `std::net::Ipv4Addr`; loopback, local interface IPs, default gateways, PID `1`, HostLens itself, core system daemons, and `root` are protected from blocking, killing, or locking.
- **Read-only mode**: If you do not want active remediation, run the container setup (`deploy/docker-compose.yml`) with read-only host mounts and without `CAP_NET_ADMIN`.

## Reporting a Vulnerability

Please report suspected security issues privately through **GitHub Security Advisories** (`Security` tab → `Report a vulnerability`) rather than opening a public issue, including the affected crate/component and reproduction steps.
