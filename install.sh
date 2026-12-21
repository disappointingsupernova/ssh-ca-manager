#!/usr/bin/env bash
# Install ssh-ca-manager to /opt/ssh-ca-manager and /usr/bin.
set -euo pipefail

[[ $EUID == 0 ]] || { echo "Run as root." >&2; exit 1; }

REPO_DIR="$(cd "$(dirname "$0")" && pwd -P)"
INSTALL_DIR="/opt/ssh-ca-manager"
BIN_USER="/usr/bin/ssh-ca-manager"
BIN_HOST="/usr/bin/ssh-host-ca-manager"
CONF_DIR="/etc/ssh-ca-manager"
CONF_FILE="${CONF_DIR}/config"

mkdir -p "${INSTALL_DIR}/lib"
install -o root -g root -m 755 "${REPO_DIR}/lib/ssh-ca-manager.sh"      "${INSTALL_DIR}/lib/ssh-ca-manager.sh"
install -o root -g root -m 755 "${REPO_DIR}/lib/ssh-host-ca-manager.sh" "${INSTALL_DIR}/lib/ssh-host-ca-manager.sh"
install -o root -g root -m 755 "${REPO_DIR}/bin/ssh-ca-manager"         "${BIN_USER}"
install -o root -g root -m 755 "${REPO_DIR}/bin/ssh-host-ca-manager"    "${BIN_HOST}"

if [[ ! -f $CONF_FILE ]]; then
    mkdir -p "$CONF_DIR"
    install -o root -g root -m 640 "${REPO_DIR}/config/ssh-ca-manager.conf.example" "$CONF_FILE"
    echo "Config installed to ${CONF_FILE} — edit before first use."
else
    echo "Config already exists at ${CONF_FILE} — not overwritten."
fi

echo "Installed:"
echo "  ${INSTALL_DIR}/lib/ssh-ca-manager.sh"
echo "  ${INSTALL_DIR}/lib/ssh-host-ca-manager.sh"
echo "  ${BIN_USER}"
echo "  ${BIN_HOST}"
