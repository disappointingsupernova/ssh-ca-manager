# Getting Started

## Prerequisites

- Linux (offline/air-gapped CA machine recommended)
- Root access
- `openssh-client` or `openssh-server` (provides `ssh-keygen`)
- `util-linux` (provides `flock`)
- GNU coreutils (`awk`, `sed`, `find`, `date`, `mktemp`, `stat`, `sha256sum`)

## Installation

Clone the repository and run the installer as root:

```bash
git clone https://github.com/disappointingsupernova/ssh-ca-manager /opt/ssh-ca-manager-repo
cd /opt/ssh-ca-manager-repo
sudo bash install.sh
```

The installer checks for missing dependencies and installs them via `apt`, `dnf`, or `yum` if needed. It then copies scripts to `/opt/ssh-ca-manager/lib/`, installs entry points to `/usr/bin/`, and writes an initial config to `/etc/ssh-ca-manager/config` if one is not already present.

## Configuration

Edit `/etc/ssh-ca-manager/config`:

```bash
SSH_CA_DIR=/root/ssh-ca        # Where your CA keys and state live
SSH_CA_NAME=bonnyfields         # Prefix for CA key filenames
SSH_CA_KRL_NAME=bonnyfields.krl
# SSH_CA_WARN_DAYS=30
```

## Generating CA Keys

The tool manages existing keys and does not generate the initial CA key pair. Run the following once on the CA machine before first use:

```bash
mkdir -p /root/ssh-ca
chmod 700 /root/ssh-ca
cd /root/ssh-ca

# User CA
ssh-keygen -t ed25519 -a 100 -C "bonnyfields-ssh-user-ca-$(date +%Y)" \
    -f bonnyfields_ssh_user_ca

# Host CA
ssh-keygen -t ed25519 -a 100 -C "bonnyfields-ssh-host-ca-$(date +%Y)" \
    -f bonnyfields_ssh_host_ca

chmod 600 bonnyfields_ssh_user_ca bonnyfields_ssh_host_ca
chmod 644 bonnyfields_ssh_user_ca.pub bonnyfields_ssh_host_ca.pub
```

## First Run

Check CA key presence, permissions, and consistency:

```bash
ssh-ca-manager --ca-health
```

Open the interactive menu:

```bash
ssh-ca-manager
```

## Signing Your First User Key

```mermaid
sequenceDiagram
    participant U as Operator
    participant CA as ssh-ca-manager
    participant FS as CA Directory

    U->>CA: ssh-ca-manager (menu option 1)
    U->>CA: Paste or provide public key path
    CA->>CA: Validate key format
    U->>CA: Set key ID, principals, validity
    CA->>FS: Reserve next serial (.last-serial)
    CA->>CA: ssh-keygen -s (sign)
    CA->>CA: Verify issued cert matches CA + key
    CA->>FS: Save cert to user_keys/
    CA->>U: Print certificate
```

1. Obtain the user's public key (e.g. `~/.ssh/id_ed25519.pub`)
2. Run `ssh-ca-manager` and choose **1) Sign new user key**
3. Provide the public key path or paste the key inline
4. Set a key ID (e.g. `louis-2025`), principal(s) (e.g. `superadmin`), and validity (e.g. `-5m:+26w`)
5. Confirm and the signed certificate is saved to `user_keys/` and printed to stdout

Copy the certificate to the client:

```bash
# On the client machine
cat >> ~/.ssh/id_ed25519-cert.pub   # paste the certificate line
```

Use `-i ~/.ssh/id_ed25519-cert.pub` or configure it in `~/.ssh/config`.

## Distributing Trust to Servers

Export the public trust material from the CA machine:

```bash
ssh-ca-manager --export-trust
```

This creates a timestamped directory under `exports/` containing the CA public keys, KRL, and a SHA256SUMS file. Transfer the contents to managed servers via an authenticated channel (e.g. Ansible, SCP).

On each managed server, configure sshd:

```
# /etc/ssh/sshd_config
TrustedUserCAKeys /etc/ssh/trusted_user_ca.pub
```

See [operations.md](operations.md) for host certificate setup.
