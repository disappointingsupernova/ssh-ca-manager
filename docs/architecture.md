# Architecture

## Overview

ssh-ca-manager is a self-contained OpenSSH Certificate Authority management tool designed to run on an offline or air-gapped CA machine. It manages the full lifecycle of SSH certificates — issuance, renewal, revocation, and trust export — without any network dependencies.

## Component Overview

```mermaid
graph TD
    subgraph CA Machine
        wrapper["bin/ssh-ca-manager\n(entry point)"]
        core["lib/ssh-ca-manager.sh\n(core logic)"]
        cfg["/etc/ssh-ca-manager/config"]
        cadir["$SSH_CA_DIR\n(keys + state)"]
        wrapper -->|sources| cfg
        wrapper -->|execs| core
        core -->|reads/writes| cadir
    end

    subgraph Managed Server
        hwrapper["bin/ssh-host-ca-manager\n(entry point)"]
        hcore["lib/ssh-host-ca-manager.sh\n(core logic)"]
        sshd[sshd]
        hwrapper -->|execs| hcore
        hcore -->|reloads| sshd
    end

    cadir -->|trust bundle exported| bundle[(Trust Bundle)]
    bundle -->|transferred manually| hcore
```

## Components

### `bin/ssh-ca-manager`
Thin shell wrapper installed to `/usr/bin/ssh-ca-manager`. Loads config from the first available location (see [Configuration](#configuration)) then execs the real script. This is the only entry point operators interact with directly.

### `bin/ssh-host-ca-manager`
Companion wrapper installed to `/usr/bin/ssh-host-ca-manager`. Runs on managed Linux SSH servers — not the CA machine — to audit, install certificates, and manage user CA trust.

### `lib/ssh-ca-manager.sh`
Core CA management script. Handles:
- Signing new user and host keys
- Renewing existing certificates
- Certificate inventory and expiry tracking
- CA key-pair health checks
- KRL (Key Revocation List) management
- Trust material export
- CA rotation preparation

### `lib/ssh-host-ca-manager.sh`
Server-side companion script. Handles:
- Auditing effective sshd trust configuration
- Installing new host certificates (with rollback)
- Adding user CA keys for overlap rotation
- Deriving public keys from configured host private keys

### `config/ssh-ca-manager.conf.example`
Template configuration file. Copied to `/etc/ssh-ca-manager/config` on install.

## Configuration

Config is loaded at startup from the first file found, in order:

1. `/etc/ssh-ca-manager/config` — system-wide (preferred)
2. `~/.ssh-ca-manager/config` — per-user override
3. `/opt/ssh-ca-manager/.env` — install-dir fallback

| Variable | Default | Description |
|---|---|---|
| `SSH_CA_DIR` | `/root/ssh-ca` | Directory containing CA keys and state |
| `SSH_CA_NAME` | `bonnyfields` | Prefix for CA key filenames |
| `SSH_CA_KRL_NAME` | `${SSH_CA_NAME}.krl` | KRL filename under `revocations/` |
| `SSH_CA_WARN_DAYS` | `30` | Days before expiry to flag as EXPIRING |

## CA Directory Layout

```mermaid
graph TD
    root["$SSH_CA_DIR/"]
    root --> uca["${CA_NAME}_ssh_user_ca\n(600)"]
    root --> ucap["${CA_NAME}_ssh_user_ca.pub\n(644)"]
    root --> hca["${CA_NAME}_ssh_host_ca\n(600)"]
    root --> hcap["${CA_NAME}_ssh_host_ca.pub\n(644)"]
    root --> uk["user_keys/ (700)"]
    root --> hk["host_keys/ (700)"]
    root --> ar["archive/ (700)"]
    root --> ro["rotations/ (700)"]
    root --> ex["exports/ (700)"]
    root --> rv["revocations/ (700)"]
    rv --> rva["archive/"]
    root --> ls[".last-serial"]
    root --> lk[".ca-manager.lock"]
    root --> el["events.log"]
```

## Install Layout

```
/opt/ssh-ca-manager/
└── lib/
    ├── ssh-ca-manager.sh
    └── ssh-host-ca-manager.sh

/usr/bin/
├── ssh-ca-manager
└── ssh-host-ca-manager

/etc/ssh-ca-manager/
└── config
```

## Security Model

- CA private keys never leave `$SSH_CA_DIR` and are never displayed or exported
- All managed directories are enforced to `700` (owner-only) on every startup
- CA private keys are enforced to `600`, public keys to `644` on every startup
- Symlinks anywhere in the CA directory are rejected at startup and abort execution
- A flock prevents concurrent instances issuing duplicate serials
- `ssh-host-ca-manager` never generates host keys or modifies `sshd_config` — it only replaces an already-configured `HostCertificate` path
