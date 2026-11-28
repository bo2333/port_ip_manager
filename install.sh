#!/usr/bin/env bash
# -*- coding: utf-8 -*-
# Install port-ip-manager on supported distributions.
#
# Supported:
#   Ubuntu 22.04, 24.04, 26.04 and later
#   CentOS 9 and 10 (including CentOS Stream 9/10)
#
# This installer deliberately does NOT:
#   * run `ufw reset`;
#   * flush iptables/nftables rules;
#   * disable Docker's iptables management;
#   * overwrite an existing /etc/port-ip-manager.env;
#   * overwrite an existing systemd unit;
#   * enable UFW automatically (that can lock out remote SSH sessions).
#
# The two definition files are copied byte-for-byte. No values are rewritten.

set -Eeuo pipefail

readonly PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly INSTALL_DIR="/opt/port-ip-manager"
readonly ENV_FILE="/etc/port-ip-manager.env"
readonly UNIT_FILE="/etc/systemd/system/port-ip-manager.service"

log()  { printf '[INFO] %s\n' "$*"; }
warn() { printf '[WARN] %s\n' "$*" >&2; }
fail() { printf '[ERROR] %s\n' "$*" >&2; exit 1; }

[[ "${EUID}" -eq 0 ]] || fail "Run this installer as root (sudo ./install.sh)."

for required in main.py core adapters config/port-ip-manager.def.env service/port-ip-manager.def.service; do
    [[ -e "${PROJECT_DIR}/${required}" ]] || fail "Required project file is missing: ${required}"
done

source /etc/os-release
OS_ID="${ID,,}"
OS_VERSION="${VERSION_ID%%.*}"

if [[ "${OS_ID}" == "ubuntu" ]] && (( OS_VERSION == 22 || OS_VERSION == 24 || OS_VERSION >= 26 )); then
    PLATFORM="ubuntu"
    PKG="apt"
elif [[ "${OS_ID}" == "centos" || "${OS_ID}" == "centos-stream" ]] && (( OS_VERSION == 9 || OS_VERSION == 10 )); then
    PLATFORM="centos"
    PKG="dnf"
else
    fail "Unsupported OS: ${PRETTY_NAME:-${OS_ID} ${VERSION_ID}}. Supported: Ubuntu 22/24/26+, CentOS 9/10."
fi

log "Detected ${PRETTY_NAME:-${OS_ID} ${VERSION_ID}} (${PLATFORM})"

if [[ "${PKG}" == "apt" ]]; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y python3 ca-certificates curl
    apt-get install -y ufw iptables
else
    dnf install -y python3 firewalld iptables ip6tables curl ca-certificates
    systemctl enable --now firewalld
fi

# Ubuntu Docker rules are managed directly through Docker's DOCKER-USER hook.
# No ufw-docker helper or UFW after.rules/after6.rules mutation is required.
# The adapter fails closed if Docker has not created the expected chain.
if [[ "${PLATFORM}" == "ubuntu" ]] && ! command -v docker >/dev/null 2>&1; then
    warn "Docker CLI is not installed. Host-port management remains available; Docker requests will fail until Docker is installed."
fi

# Copy application code.
# Keep the entry-point filename identical to the systemd unit:
#   ExecStart=/usr/bin/python3 /opt/port-ip-manager/main.py
# Do not rename main.py; the service unit and installed file must agree.
install -d -m 0755 "${INSTALL_DIR}"
install -d -m 0755 "${INSTALL_DIR}/core" "${INSTALL_DIR}/adapters"
install -m 0644 "${PROJECT_DIR}/main.py" "${INSTALL_DIR}/main.py"
cp -a "${PROJECT_DIR}/core/." "${INSTALL_DIR}/core/"
cp -a "${PROJECT_DIR}/adapters/." "${INSTALL_DIR}/adapters/"
find "${INSTALL_DIR}" -type d -exec chmod 0755 {} +
find "${INSTALL_DIR}" -type f -name '*.py' -exec chmod 0644 {} +

# Preserve the supplied templates exactly. Existing administrator-managed files
# are never overwritten during an upgrade.
if [[ ! -e "${ENV_FILE}" ]]; then
    install -m 0600 "${PROJECT_DIR}/config/port-ip-manager.def.env" "${ENV_FILE}"
    log "Installed default environment file: ${ENV_FILE}"
else
    warn "Keeping existing ${ENV_FILE}; review new template options manually if needed."
fi
if grep -qE '^PIM_PASSWORD[[:space:]]*=[[:space:]]*nmb[[:space:]]*$' "${ENV_FILE}"; then
    warn "PIM_PASSWORD still has the sample value 'nmb'. Change it before exposing this API to any untrusted network."
fi

if [[ ! -e "${UNIT_FILE}" ]]; then
    install -m 0644 "${PROJECT_DIR}/service/port-ip-manager.def.service" "${UNIT_FILE}"
    log "Installed systemd unit: ${UNIT_FILE}"
elif cmp -s "${PROJECT_DIR}/service/port-ip-manager.def.service" "${UNIT_FILE}"; then
    log "Existing systemd unit already matches the project template."
elif [[ "${PIM_UPDATE_SYSTEMD_UNIT:-0}" == "1" ]]; then
    # Updating an existing unit is opt-in so local administrator changes are
    # never silently overwritten during a normal installation or upgrade.
    install -m 0644 "${PROJECT_DIR}/service/port-ip-manager.def.service" "${UNIT_FILE}"
    log "Updated systemd unit from the project template: ${UNIT_FILE}"
else
    warn "Keeping existing ${UNIT_FILE}; it differs from the project template."
    warn "To intentionally install the updated template, run:"
    warn "  PIM_UPDATE_SYSTEMD_UNIT=1 bash ${PROJECT_DIR}/install.sh"
fi

install -d -m 0750 /var/lib/port-ip-manager
chown root:root /var/lib/port-ip-manager

# Validate Python syntax before registering the service.
python3 -m compileall -q "${INSTALL_DIR}" || fail "Python syntax validation failed."
systemctl daemon-reload
systemctl enable port-ip-manager.service

# Do not auto-enable UFW. If UFW is inactive, the operator must explicitly
# confirm the intended inbound SSH/API policy before enabling it.
if [[ "${PLATFORM}" == "ubuntu" ]] && ! ufw status | grep -qi '^Status: active'; then
    warn "UFW is currently inactive. It was NOT enabled automatically."
    warn "Before enabling UFW remotely, allow your SSH port and PIM_LISTEN_PORT, then enable it manually."
fi

systemctl restart port-ip-manager.service
systemctl --no-pager --full status port-ip-manager.service || true

log "Installation complete. Configuration: ${ENV_FILE}"
log "Service: systemctl status port-ip-manager.service"
log "Logs: journalctl -u port-ip-manager.service -f (application log: configured PIM_LOG_FILE)"
