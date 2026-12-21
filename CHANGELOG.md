# Changelog

All notable changes to this project will be documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-21

### Added
- GitHub Actions workflow to warn when unreleased commits or line changes
  exceed configurable thresholds since the last tag (10 commits / 200 lines)

### Fixed
- Workflow checkout detects repository object format dynamically via the
  GitHub API, supporting both sha1 and sha256 repositories

## [1.1.0] - 2026-12-21

### Added
- `--update` flag on `ssh-ca-manager` wrapper: pulls latest changes from the
  source repository and re-runs `install.sh` to deploy them
- `reissue` command (menu options 11 and 12) to re-sign an existing certificate
  with a new unique serial while preserving all other fields exactly, resolving
  duplicate serial warnings from certificates issued before the tool managed serials
- `install.sh` now writes `SSH_CA_MANAGER_REPO` into the config automatically
  so `--update` works without manual config edits
- `SSH_CA_MANAGER_REPO` documented in `config/ssh-ca-manager.conf.example`

## [1.0.0] - 2026-12-21

### Added
- Core CA management script (`lib/ssh-ca-manager.sh`) covering sign, renew,
  revoke, inventory, CA health, rotation preparation, and trust export
- Server-side companion script (`lib/ssh-host-ca-manager.sh`) with audit,
  request, install, and add-user-ca subcommands
- Thin entry-point wrappers in `bin/` installed to `/usr/bin/`
- Config loading from `/etc/ssh-ca-manager/config`, `~/.ssh-ca-manager/config`,
  or `/opt/ssh-ca-manager/.env` with no hardcoded site-specific values
- `install.sh` with prerequisite detection and automatic installation via
  apt, dnf, or yum
- Permission enforcement at startup: CA directory `700`, private keys `600`,
  public keys `644`, all managed subdirectories `700`
- Example configuration file at `config/ssh-ca-manager.conf.example`
- Documentation: architecture, getting started, operations, and security
