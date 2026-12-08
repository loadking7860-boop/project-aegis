#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_BIN_DIR="/opt/aegis/bin"
CONFIG_DIR="/etc/aegis"
ENV_FILE="${CONFIG_DIR}/aegis.env"
SYSTEMD_DIR="/etc/systemd/system"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Re-running installer with sudo..."
  exec sudo --preserve-env=AEGIS_API_KEY,AEGIS_EVENT_RETENTION_DAYS "$0" "$@"
fi

BUILD_USER="${SUDO_USER:-root}"
BUILD_HOME="$(getent passwd "${BUILD_USER}" | cut -d: -f6)"
run_as_builder() {
  if [[ "${BUILD_USER}" != "root" ]]; then
    sudo -u "${BUILD_USER}" bash -lc "export PATH=\"${BUILD_HOME}/.cargo/bin:\$PATH\"; $1"
  else
    bash -lc "$1"
  fi
}

echo "[1/6] Building release binaries as ${BUILD_USER}..."
run_as_builder "cd '${REPO_DIR}/backend' && cargo build --release"
run_as_builder "cd '${REPO_DIR}/agent' && cargo build --release"
run_as_builder "cd '${REPO_DIR}/aegis-ebpf' && cargo build --release"

echo "[2/6] Stopping any existing background or systemd AEGIS processes..."
systemctl stop aegis-ebpf.service aegis-agent.service aegis-backend.service 2>/dev/null || true
pkill -f "[t]arget/release/aegis-ebpf" 2>/dev/null || true
pkill -f "[t]arget/release/agent" 2>/dev/null || true
pkill -f "[t]arget/release/backend" 2>/dev/null || true

echo "[3/6] Provisioning 'aegis' system account and directories..."
if ! id -u aegis >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin aegis
fi
install -d -m 0755 "${INSTALL_BIN_DIR}"
install -d -m 0750 -o root -g aegis "${CONFIG_DIR}"
install -d -m 0750 -o aegis -g aegis /var/lib/aegis

echo "[4/6] Installing binaries to ${INSTALL_BIN_DIR}..."
install -m 0755 "${REPO_DIR}/backend/target/release/backend" "${INSTALL_BIN_DIR}/backend"
install -m 0755 "${REPO_DIR}/agent/target/release/agent" "${INSTALL_BIN_DIR}/agent"
install -m 0755 "${REPO_DIR}/aegis-ebpf/target/release/aegis-ebpf" "${INSTALL_BIN_DIR}/aegis-ebpf"

if [[ ! -f "${ENV_FILE}" ]]; then
  GENERATED_KEY="${AEGIS_API_KEY:-$(openssl rand -hex 32)}"
  RETENTION_DAYS="${AEGIS_EVENT_RETENTION_DAYS:-7}"
  cat << ENVEOF > "${ENV_FILE}"
# PROJECT AEGIS v2 daemon configuration
AEGIS_API_KEY=${GENERATED_KEY}
AEGIS_EVENT_RETENTION_DAYS=${RETENTION_DAYS}
AEGIS_API_URL=http://127.0.0.1:3001/api/ingest
AEGIS_BACKEND_URL=http://127.0.0.1:3001/api/ingest
RUST_LOG=info
ENVEOF
  chown root:aegis "${ENV_FILE}"
  chmod 0640 "${ENV_FILE}"
  echo "[5/6] Created ${ENV_FILE} with generated AEGIS_API_KEY."
else
  echo "[5/6] Preserving existing ${ENV_FILE}."
fi

echo "[6/6] Installing and starting systemd services..."
install -m 0644 "${REPO_DIR}/deploy/systemd/aegis-backend.service" "${SYSTEMD_DIR}/aegis-backend.service"
install -m 0644 "${REPO_DIR}/deploy/systemd/aegis-agent.service" "${SYSTEMD_DIR}/aegis-agent.service"
install -m 0644 "${REPO_DIR}/deploy/systemd/aegis-ebpf.service" "${SYSTEMD_DIR}/aegis-ebpf.service"

systemctl daemon-reload
systemctl enable --now aegis-backend.service aegis-agent.service aegis-ebpf.service

echo ""
echo "=== PROJECT AEGIS v2 Daemons Active ==="
systemctl --no-pager --full status aegis-backend.service aegis-agent.service aegis-ebpf.service | grep -E "●|Loaded:|Active:"
echo ""
echo "Bearer API key stored in ${ENV_FILE} (use 'sudo grep AEGIS_API_KEY ${ENV_FILE}' to view for the dashboard)."
