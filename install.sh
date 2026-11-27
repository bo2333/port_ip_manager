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
    apt-get install -y ufw
else
    dnf install -y python3 firewalld iptables ip6tables curl ca-certificates
    systemctl enable --now firewalld
fi

# Install the official upstream ufw-docker helper only when Docker ports are
# configured. Its `allow` command is not used by the service because upstream
# allow creates a from-any rule; the service writes source-restricted UFW route
# rules itself. ufw-docker supplies/checks the Docker-to-UFW forwarding hook.
if [[ "${PLATFORM}" == "ubuntu" ]]; then
    if [[ -f "${ENV_FILE}" ]] && grep -qE '^PIM_DOCKER_PORTS[[:space:]]*=' "${ENV_FILE}"; then
        # An explicitly empty value in the administrator's env file means the
        # Docker scope is disabled; do not fall back to the sample template.
        DOCKER_PORTS="$(sed -n 's/^PIM_DOCKER_PORTS[[:space:]]*=[[:space:]]*//p' "${ENV_FILE}" | tail -n1 | tr -d '[:space:]')"
    else
        DOCKER_PORTS="$(sed -n 's/^PIM_DOCKER_PORTS[[:space:]]*=[[:space:]]*//p' "${PROJECT_DIR}/config/port-ip-manager.def.env" | tail -n1 | tr -d '[:space:]')"
    fi
    if [[ -n "${DOCKER_PORTS}" ]]; then
        if ! command -v docker >/dev/null 2>&1; then
            warn "PIM_DOCKER_PORTS is configured, but Docker CLI is not installed. Docker requests will fail until Docker is installed."
        fi
        if ! command -v ufw-docker >/dev/null 2>&1; then
            log "Installing the upstream ufw-docker helper into /usr/local/sbin/ufw-docker"
            curl --fail --location --silent --show-error \
                https://raw.githubusercontent.com/chaifeng/ufw-docker/master/ufw-docker \
                -o /usr/local/sbin/ufw-docker
            chmod 0755 /usr/local/sbin/ufw-docker
        fi
        if ! ufw-docker check >/dev/null 2>&1; then
            if [[ "${PIM_INSTALL_UFW_DOCKER:-0}" == "1" ]]; then
                log "Applying ufw-docker integration (backs up and updates UFW after.rules files)."
                ufw-docker install
            elif [[ -t 0 ]]; then
                printf '\nufw-docker integration is not installed. It updates UFW after.rules/after6.rules.\n'
                read -r -p "Apply ufw-docker integration now? [y/N] " answer
                if [[ "${answer}" =~ ^[Yy]$ ]]; then
                    ufw-docker install
                else
                    warn "Skipped ufw-docker integration. Docker operations will fail until it is installed."
                fi
            else
                warn "ufw-docker integration is not installed. Review its changes, then run: ufw-docker install"
            fi
        else
            log "ufw-docker integration check passed."
        fi
    fi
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
