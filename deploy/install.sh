#!/usr/bin/env bash
# HostLens v2 (hostlens-rs) Universal Linux Installer
# Installs the single static musl binary and configures a systemd service.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/ycwsjc/hostlens/main/deploy/install.sh | sudo bash
#   sudo bash install.sh --binary ./hostlens --bind 0.0.0.0:28090
#   sudo bash install.sh --mode agent --hub https://hub.example.com:28090 --token <TOKEN> --node-id edge-01
#   sudo bash install.sh --uninstall

set -euo pipefail

REPO="${HOSTLENS_REPO:-ycwsjc/hostlens}"
VERSION="${HOSTLENS_VERSION:-latest}"
MODE="serve"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/hostlens"
DATA_DIR="/var/lib/hostlens"
SERVICE_NAME="hostlens"
BIND_ADDR="127.0.0.1:28090"
HUB_URL=""
API_TOKEN=""
NODE_ID=""
INTERVAL="15"
LOCAL_BINARY=""
UNINSTALL=0

log()  { printf '[hostlens-install] %s\n' "$*"; }
warn() { printf '[hostlens-install] WARN: %s\n' "$*" >&2; }
die()  { printf '[hostlens-install] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
HostLens v2 Universal Linux Installer

Options:
  --mode <serve|agent>     Run as full Hub + local node (default: serve) or remote Agent
  --binary <path>          Install from a local prebuilt static hostlens binary
  --version <tag|latest>   Release version to download when --binary is omitted (default: latest)
  --install-dir <dir>      Binary installation directory (default: /usr/local/bin)
  --config-dir <dir>       Configuration directory (default: /etc/hostlens)
  --data-dir <dir>         SQLite WAL & baseline data directory (default: /var/lib/hostlens)
  --service-name <name>    systemd unit name without .service (default: hostlens)
  --bind <ip:port>         Bind address for serve mode (default: 127.0.0.1:28090)
  --hub <url>              Hub URL for agent mode (required when --mode agent)
  --token <secret>         API token (for Hub auth or Agent ingest authentication)
  --node-id <id>           Custom node identifier for agent mode (default: hostname)
  --interval <seconds>     Agent reporting interval in seconds (default: 15)
  --uninstall              Stop service and remove systemd unit & binary (keeps data by default)
  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --mode)         MODE="$2"; shift 2 ;;
        --binary)       LOCAL_BINARY="$2"; shift 2 ;;
        --version)      VERSION="$2"; shift 2 ;;
        --install-dir)  INSTALL_DIR="$2"; shift 2 ;;
        --config-dir)   CONFIG_DIR="$2"; shift 2 ;;
        --data-dir)     DATA_DIR="$2"; shift 2 ;;
        --service-name) SERVICE_NAME="$2"; shift 2 ;;
        --bind)         BIND_ADDR="$2"; shift 2 ;;
        --hub)          HUB_URL="$2"; shift 2 ;;
        --token)        API_TOKEN="$2"; shift 2 ;;
        --node-id)      NODE_ID="$2"; shift 2 ;;
        --interval)     INTERVAL="$2"; shift 2 ;;
        --uninstall)    UNINSTALL=1; shift ;;
        -h|--help)      usage; exit 0 ;;
        *)              die "Unknown argument: $1 (use --help for usage)" ;;
    esac
done

[[ "$(id -u)" -eq 0 ]] || die "Please run this installer as root (sudo)."

UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
BIN_PATH="${INSTALL_DIR}/hostlens"

if [[ "${UNINSTALL}" -eq 1 ]]; then
    log "Stopping and removing ${SERVICE_NAME}.service..."
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop "${SERVICE_NAME}.service" 2>/dev/null || true
        systemctl disable "${SERVICE_NAME}.service" 2>/dev/null || true
    fi
    rm -f "${UNIT_FILE}" "${BIN_PATH}"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload
    fi
    log "Removed ${BIN_PATH} and ${UNIT_FILE}."
    log "Configuration (${CONFIG_DIR}) and data (${DATA_DIR}) were preserved."
    exit 0
fi

[[ "${MODE}" == "serve" || "${MODE}" == "agent" ]] || die "--mode must be 'serve' or 'agent'"
if [[ "${MODE}" == "agent" && -z "${HUB_URL}" ]]; then
    die "--hub <url> is required when --mode agent is selected."
fi

ARCH="$(uname -m)"
case "${ARCH}" in
    x86_64|amd64) TARGET="x86_64-unknown-linux-musl" ;;
    *)            die "Unsupported architecture: ${ARCH}. Currently x86_64 static musl builds are provided." ;;
esac

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

mkdir -p "${INSTALL_DIR}" "${CONFIG_DIR}/rules" "${DATA_DIR}"
chmod 750 "${CONFIG_DIR}" "${DATA_DIR}"

if [[ -n "${LOCAL_BINARY}" ]]; then
    [[ -f "${LOCAL_BINARY}" ]] || die "Local binary not found: ${LOCAL_BINARY}"
    log "Installing from local binary: ${LOCAL_BINARY}"
    install -m 0755 "${LOCAL_BINARY}" "${BIN_PATH}"
else
    command -v curl >/dev/null 2>&1 || die "curl is required to download release artifacts."
    command -v tar  >/dev/null 2>&1 || die "tar is required to extract release artifacts."

    if [[ "${VERSION}" == "latest" ]]; then
        BASE_URL="https://github.com/${REPO}/releases/latest/download"
    else
        BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
    fi

    TARBALL="hostlens-${TARGET}.tar.gz"
    log "Downloading ${BASE_URL}/${TARBALL}..."
    curl -fsSL "${BASE_URL}/${TARBALL}" -o "${TMP_DIR}/${TARBALL}"

    if curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt" 2>/dev/null; then
        log "Verifying SHA-256 checksum..."
        if command -v sha256sum >/dev/null 2>&1; then
            (cd "${TMP_DIR}" && grep " ${TARBALL}$" SHA256SUMS.txt | sha256sum -c -)
        else
            warn "sha256sum not available; skipping checksum verification."
        fi
    else
        warn "SHA256SUMS.txt not found for release; skipping checksum verification."
    fi

    tar -xzf "${TMP_DIR}/${TARBALL}" -C "${TMP_DIR}"
    EXTRACTED_BIN="$(find "${TMP_DIR}" -maxdepth 2 -type f -name 'hostlens' | head -n 1)"
    [[ -n "${EXTRACTED_BIN}" ]] || die "Archive did not contain a 'hostlens' binary."
    install -m 0755 "${EXTRACTED_BIN}" "${BIN_PATH}"

    if [[ -f "${TMP_DIR}/rules/builtin_rules.yaml" && ! -f "${CONFIG_DIR}/rules/builtin_rules.yaml" ]]; then
        install -m 0640 "${TMP_DIR}/rules/builtin_rules.yaml" "${CONFIG_DIR}/rules/builtin_rules.yaml"
    fi
    if [[ -f "${TMP_DIR}/config.example.yaml" && ! -f "${CONFIG_DIR}/config.example.yaml" ]]; then
        install -m 0640 "${TMP_DIR}/config.example.yaml" "${CONFIG_DIR}/config.example.yaml"
    fi
fi

# Verify binary executes cleanly on this kernel
"${BIN_PATH}" --version >/dev/null 2>&1 || die "Installed binary failed to execute on this host."

if [[ ! -f "${CONFIG_DIR}/config.yaml" ]]; then
    log "Writing default configuration to ${CONFIG_DIR}/config.yaml..."
    TOKEN_YAML="null"
    [[ -n "${API_TOKEN}" ]] && TOKEN_YAML="\"${API_TOKEN}\""
    NODE_YAML="local"
    [[ -n "${NODE_ID}" ]] && NODE_YAML="${NODE_ID}"
    cat > "${CONFIG_DIR}/config.yaml" <<EOF
# HostLens v2 Configuration
bind_addr: "${BIND_ADDR}"
node_id: "${NODE_YAML}"
api_token: ${TOKEN_YAML}
data_dir: "${DATA_DIR}"
sandbox_dir: "${DATA_DIR}/sandbox"
metrics_interval_sec: 5
security_scan_interval_sec: 300
metrics_retention_hours: 24
rules_path: "${CONFIG_DIR}/rules/builtin_rules.yaml"
enable_inotify_fim: true

monitored_endpoints: []
monitored_services:
  - "sshd"
  - "firewalld"
  - "crond"
  - "rsyslog"

protected_ips:
  - "127.0.0.1"
  - "::1"
protected_users:
  - "root"

fim_paths:
  - "/etc/passwd"
  - "/etc/shadow"
  - "/etc/group"
  - "/etc/sudoers"
  - "/etc/ssh/sshd_config"
  - "/etc/crontab"

thresholds:
  cpu_warn: 75.0
  cpu_crit: 90.0
  mem_warn: 80.0
  mem_crit: 92.0
  disk_warn: 80.0
  disk_crit: 92.0
  ssh_fail_threshold: 5

webhooks: []
EOF
    chmod 0640 "${CONFIG_DIR}/config.yaml"
fi

if [[ "${MODE}" == "serve" ]]; then
    EXEC_START="${BIN_PATH} serve --config ${CONFIG_DIR}/config.yaml --bind ${BIND_ADDR}"
    DESC="HostLens v2 Security Monitor & HIDS Hub"
else
    NODE_ARG=""
    [[ -n "${NODE_ID}" ]] && NODE_ARG=" --node-id ${NODE_ID}"
    TOKEN_ARG=""
    [[ -n "${API_TOKEN}" ]] && TOKEN_ARG=" --token ${API_TOKEN}"
    EXEC_START="${BIN_PATH} agent --hub ${HUB_URL}${TOKEN_ARG}${NODE_ARG} --interval ${INTERVAL} --config ${CONFIG_DIR}/config.yaml"
    DESC="HostLens v2 Remote Security Agent"
fi

if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    log "Writing systemd unit ${UNIT_FILE}..."
    cat > "${UNIT_FILE}" <<EOF
[Unit]
Description=${DESC}
Documentation=https://github.com/${REPO}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=${DATA_DIR}
ExecStart=${EXEC_START}
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536
MemoryLimit=128M
StandardOutput=journal
StandardError=journal
SyslogIdentifier=${SERVICE_NAME}

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now "${SERVICE_NAME}.service"
    sleep 1
    systemctl is-active --quiet "${SERVICE_NAME}.service" || die "${SERVICE_NAME}.service failed to start. Check: journalctl -u ${SERVICE_NAME} -n 50"
    log "${SERVICE_NAME}.service is active and running."
else
    warn "systemd not detected. Start manually with:"
    warn "  ${EXEC_START}"
fi

log "Installation complete."
if [[ "${MODE}" == "serve" ]]; then
    log "Web Console: http://${BIND_ADDR}"
    if [[ "${BIND_ADDR}" != 127.0.0.1:* && "${BIND_ADDR}" != localhost:* && -z "${API_TOKEN}" ]]; then
        warn "HostLens is listening on ${BIND_ADDR} without an api_token configured."
        warn "Set 'api_token' in ${CONFIG_DIR}/config.yaml before exposing to untrusted networks."
    fi
fi
