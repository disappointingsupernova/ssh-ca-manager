# Security Policy

## Supported Versions

Only the latest release on `main` is supported.

## Reporting a Vulnerability

Do not open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately via [GitHub Security Advisories](https://github.com/disappointingsupernova/ssh-ca-manager/security/advisories/new).

Include:

- A description of the vulnerability and its potential impact
- Steps to reproduce or a proof of concept
- The version or commit you tested against

You can expect an acknowledgement within 5 working days. If a fix is warranted, a patched release will be issued and you will be credited unless you prefer otherwise.

## Scope

Issues in scope include:

- Private key material exposure through any code path
- Serial collision or KRL bypass enabling unauthorised authentication
- Privilege escalation via the install script or wrappers
- Symlink or path traversal attacks against CA state

Issues out of scope include:

- Security of the underlying OpenSSH implementation
- Physical security of the CA machine
- Operator misconfiguration (e.g. weak passphrases, insecure transfer channels)
