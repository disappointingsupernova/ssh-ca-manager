# ssh-ca-manager

OpenSSH Certificate Authority manager for offline/air-gapped CA machines. Manages the full lifecycle of SSH certificates — issuance, renewal, revocation, and trust export — for both user and host certificates.

## Features

- Sign and renew user and host SSH certificates
- Certificate inventory with expiry tracking and warnings
- KRL (Key Revocation List) management
- CA key-pair health checks
- CA rotation preparation with overlap trust bundles
- Trust material export for distribution to managed servers
- Server-side companion tool for host certificate installation and user CA trust management
- Configurable via `/etc/ssh-ca-manager/config` — no hardcoded paths or names
- Enforces secure permissions on CA directory and key files at startup

## How It Works

```mermaid
flowchart LR
    op([Operator]) -->|runs| ca[ssh-ca-manager\non CA machine]
    ca -->|signs| cert[Certificate]
    ca -->|exports| bundle[Trust Bundle\npublic keys + KRL]
    bundle -->|transferred via\ntrusted channel| srv[Managed Server]
    cert -->|copied to| client[SSH Client]
    client -->|authenticates via| srv
    srv -->|host cert installed by| hca[ssh-host-ca-manager\non server]
```

## Quick Start

```bash
git clone https://github.com/disappointingsupernova/ssh-ca-manager /opt/ssh-ca-manager-repo
cd /opt/ssh-ca-manager-repo
sudo bash install.sh

# Edit config
sudo vi /etc/ssh-ca-manager/config

# Check CA health
ssh-ca-manager --ca-health

# Interactive menu
ssh-ca-manager
```

See [docs/getting-started.md](docs/getting-started.md) for full setup including CA key generation.

## Usage

```
ssh-ca-manager [--inventory|--attention|--ca-health|--verify-ca|--export-trust]
```

Run without arguments for the interactive menu.

```
ssh-host-ca-manager <audit|request|install|add-user-ca> [args...]
```

Run `ssh-host-ca-manager --help` for full usage. Runs on managed servers, not the CA machine.

## Configuration

Copy `config/ssh-ca-manager.conf.example` to `/etc/ssh-ca-manager/config` and edit:

| Variable | Default | Description |
|---|---|---|
| `SSH_CA_DIR` | `/root/ssh-ca` | Directory containing CA keys and state |
| `SSH_CA_NAME` | `bonnyfields` | Prefix for CA key filenames |
| `SSH_CA_KRL_NAME` | `${SSH_CA_NAME}.krl` | KRL filename under `revocations/` |
| `SSH_CA_WARN_DAYS` | `30` | Days before expiry to flag as EXPIRING |

Config is loaded from the first file found: `/etc/ssh-ca-manager/config`, `~/.ssh-ca-manager/config`, or `/opt/ssh-ca-manager/.env`.

## Repository Layout

```
ssh-ca-manager/
├── README.md
├── install.sh                        # Installer (run as root)
├── bin/
│   ├── ssh-ca-manager                # Entry point → /usr/bin/ssh-ca-manager
│   └── ssh-host-ca-manager           # Entry point → /usr/bin/ssh-host-ca-manager
├── lib/
│   ├── ssh-ca-manager.sh             # Core CA management script
│   └── ssh-host-ca-manager.sh        # Server-side companion script
├── config/
│   └── ssh-ca-manager.conf.example   # Configuration template
└── docs/
    ├── architecture.md               # Component overview and security model
    ├── getting-started.md            # Installation and first use
    ├── operations.md                 # Day-to-day operational procedures
    └── security.md                   # Threat model and security properties
```

## Documentation

- [Architecture](docs/architecture.md) — components, config, directory layout, security model
- [Getting Started](docs/getting-started.md) — installation, CA key generation, first certificate
- [Operations](docs/operations.md) — signing, renewal, revocation, rotation, host certificates
- [Security](docs/security.md) — threat model, key material handling, recommendations

## Requirements

- Linux (offline/air-gapped CA machine recommended)
- `openssh-client` (`ssh-keygen`)
- `util-linux` (`flock`)
- GNU coreutils (`awk`, `sed`, `find`, `date`, `mktemp`, `stat`, `sha256sum`)
- Root access for install and CA operations
