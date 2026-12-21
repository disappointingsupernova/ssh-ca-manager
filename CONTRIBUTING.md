# Contributing

## Reporting Issues

Use the GitHub issue tracker. For security vulnerabilities, follow the process in [SECURITY.md](SECURITY.md) rather than opening a public issue.

Include the following in bug reports:

- OS and distribution version
- OpenSSH version (`ssh -V`)
- The exact command run and the full output
- Whether the CA directory is on a standard local filesystem

## Submitting Changes

1. Fork the repository and create a branch from `main`
2. Keep changes focused — one logical change per pull request
3. Test on a non-production CA directory before submitting
4. Update `CHANGELOG.md` under an `[Unreleased]` section
5. Open a pull request with a clear description of what changed and why

## Commit Style

Follow the existing commit message format:

```
type(scope): short summary in imperative mood

Longer explanation if needed. Describe what changed and why,
not how (the diff shows that). Wrap at 72 characters.
```

Types: `feat`, `fix`, `docs`, `build`, `refactor`, `test`

## Scope

This tool is intentionally minimal and runs on an offline machine. Proposals that add network access, external dependencies, or automatic trust decisions are unlikely to be accepted. When in doubt, open an issue to discuss before writing code.

## Code Style

- Bash only, no external interpreters
- `set -euo pipefail` and `umask 077` at the top of every script
- No hardcoded site-specific values — everything configurable via the config file
- Prefer explicit error messages over silent failures
- All file operations on CA state must be atomic where possible (temp file + `mv`)
