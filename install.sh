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

# ---------------------------------------------------------------------------
# Prerequisites
# ---------------------------------------------------------------------------

# Commands required at runtime and which package provides them on Debian/Ubuntu
# and RHEL/Fedora family systems.
declare -A CMD_PKG_DEB=(
    [ssh-keygen]="openssh-client"
    [flock]="util-linux"
    [awk]="gawk"
    [sed]="sed"
    [find]="findutils"
    [date]="coreutils"
    [mktemp]="coreutils"
    [stat]="coreutils"
    [sha256sum]="coreutils"
)
declare -A CMD_PKG_RPM=(
    [ssh-keygen]="openssh"
    [flock]="util-linux"
    [awk]="gawk"
    [sed]="sed"
    [find]="findutils"
    [date]="coreutils"
    [mktemp]="coreutils"
    [stat]="coreutils"
    [sha256sum]="coreutils"
)

detect_pkg_manager() {
    if command -v apt-get >/dev/null 2>&1; then echo "apt"
    elif command -v dnf >/dev/null 2>&1;     then echo "dnf"
    elif command -v yum >/dev/null 2>&1;     then echo "yum"
    else echo "unknown"; fi
}

check_and_install_prereqs() {
    local pkg_mgr missing_cmds=() missing_pkgs=() cmd pkg
    pkg_mgr=$(detect_pkg_manager)

    for cmd in "${!CMD_PKG_DEB[@]}"; do
        command -v "$cmd" >/dev/null 2>&1 || missing_cmds+=("$cmd")
    done

    if [[ ${#missing_cmds[@]} -eq 0 ]]; then
        echo "All prerequisites satisfied."
        return 0
    fi

    echo "Missing commands: ${missing_cmds[*]}"

    if [[ $pkg_mgr == "unknown" ]]; then
        echo "ERROR: Cannot detect a supported package manager (apt/dnf/yum)." >&2
        echo "Please install the following manually and re-run install.sh:" >&2
        for cmd in "${missing_cmds[@]}"; do
            echo "  $cmd  (Debian: ${CMD_PKG_DEB[$cmd]}, RHEL: ${CMD_PKG_RPM[$cmd]})" >&2
        done
        exit 1
    fi

    # Deduplicate packages
    declare -A seen=()
    for cmd in "${missing_cmds[@]}"; do
        if [[ $pkg_mgr == "apt" ]]; then pkg="${CMD_PKG_DEB[$cmd]}"
        else                              pkg="${CMD_PKG_RPM[$cmd]}"; fi
        [[ -n ${seen[$pkg]-} ]] || { missing_pkgs+=("$pkg"); seen[$pkg]=1; }
    done

    echo "Installing via ${pkg_mgr}: ${missing_pkgs[*]}"
    case "$pkg_mgr" in
        apt) apt-get install -y "${missing_pkgs[@]}" ;;
        dnf) dnf install -y "${missing_pkgs[@]}" ;;
        yum) yum install -y "${missing_pkgs[@]}" ;;
    esac

    # Verify everything is now present
    local still_missing=()
    for cmd in "${missing_cmds[@]}"; do
        command -v "$cmd" >/dev/null 2>&1 || still_missing+=("$cmd")
    done
    if [[ ${#still_missing[@]} -gt 0 ]]; then
        echo "ERROR: Still missing after install attempt: ${still_missing[*]}" >&2
        exit 1
    fi
    echo "All prerequisites installed."
}

echo "Checking prerequisites..."
check_and_install_prereqs

# ---------------------------------------------------------------------------
# Install scripts and config
# ---------------------------------------------------------------------------

mkdir -p "${INSTALL_DIR}/lib"
install -o root -g root -m 755 "${REPO_DIR}/lib/ssh-ca-manager.sh"      "${INSTALL_DIR}/lib/ssh-ca-manager.sh"
install -o root -g root -m 755 "${REPO_DIR}/lib/ssh-host-ca-manager.sh" "${INSTALL_DIR}/lib/ssh-host-ca-manager.sh"
install -o root -g root -m 755 "${REPO_DIR}/bin/ssh-ca-manager"         "${BIN_USER}"
install -o root -g root -m 755 "${REPO_DIR}/bin/ssh-host-ca-manager"    "${BIN_HOST}"

if [[ ! -f $CONF_FILE ]]; then
    mkdir -p "$CONF_DIR"
    install -o root -g root -m 640 "${REPO_DIR}/config/ssh-ca-manager.conf.example" "$CONF_FILE"
    # Record where the repo lives so --update can find it.
    sed -i "s|^# SSH_CA_MANAGER_REPO=.*|SSH_CA_MANAGER_REPO=${REPO_DIR}|" "$CONF_FILE"
    echo "Config installed to ${CONF_FILE} — edit before first use."
else
    # Ensure SSH_CA_MANAGER_REPO is present in an existing config.
    if ! grep -q '^SSH_CA_MANAGER_REPO=' "$CONF_FILE"; then
        echo "SSH_CA_MANAGER_REPO=${REPO_DIR}" >> "$CONF_FILE"
        echo "Added SSH_CA_MANAGER_REPO=${REPO_DIR} to existing config."
    fi
    echo "Config already exists at ${CONF_FILE} — not overwritten."
fi

echo ""
echo "Installed:"
echo "  ${INSTALL_DIR}/lib/ssh-ca-manager.sh"
echo "  ${INSTALL_DIR}/lib/ssh-host-ca-manager.sh"
echo "  ${BIN_USER}"
echo "  ${BIN_HOST}"
