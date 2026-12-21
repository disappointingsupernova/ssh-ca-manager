# Security

## Threat Model

This tool is designed to run on an **offline or air-gapped CA machine**. The primary threats it defends against are:

- Accidental exposure of CA private key material
- Issuance of certificates with duplicate serials (enabling KRL bypass)
- Symlink attacks against CA state files
- Concurrent execution causing race conditions
- Importing malformed or malicious public keys
- Signing with a compromised or mismatched CA

## Defence Layers

```mermaid
flowchart TD
    subgraph Startup
        A[Enforce CA dir 700] --> B[Enforce private keys 600]
        B --> C[Enforce public keys 644]
        C --> D[Enforce subdirs 700]
        D --> E[Reject symlinks]
        E --> F[Acquire flock]
    end

    subgraph Signing
        G[Validate key format\nregex + ssh-keygen -l] --> H[Check not revoked\nKRL query]
        H --> I[Reserve serial atomically]
        I --> J[Sign with ssh-keygen -s]
        J --> K[Verify cert CA fingerprint\nmatches expected]
        K --> L[Verify cert key fingerprint\nmatches input]
        L --> M[Commit to disk]
    end

    subgraph Revocation
        N[Stage new KRL] --> O[Verify entry present\nin staged KRL]
        O --> P[Archive old KRL]
        P --> Q[Atomic mv into place]
    end
```

## Key Material

- CA private keys are **never displayed, exported, or transmitted** by any code path
- Private keys are enforced to mode `600` (owner read-only) on every startup
- Public keys are enforced to mode `644`
- The CA directory is enforced to mode `700` on every startup
- All managed subdirectories (`user_keys`, `host_keys`, `archive`, `rotations`, `exports`, `revocations`) are enforced to `700`
- Symlinks anywhere in the CA directory are rejected at startup and abort execution

## Input Validation

- Public keys are validated against a strict regex before any signing operation
- Keys are rejected if they contain newlines, carriage returns, options prefixes, or certificate material
- `ssh-keygen -l` is run against every validated key as a secondary check
- Certificate type (user/host) is verified against the expected folder after signing
- The signing CA fingerprint is verified against the issued certificate before it is committed

## Serial Integrity

- A flock on `.ca-manager.lock` prevents two instances running concurrently
- The serial high-water mark in `.last-serial` is updated atomically via a temp file and `mv`
- All existing certificates in `user_keys/`, `host_keys/`, and `archive/` are scanned on each issuance to detect manually issued certificates that may have advanced the serial counter
- Serial zero is explicitly rejected for revocation (it would revoke by key ID, not serial)

## KRL Management

- The KRL is updated atomically: a staged copy is built, verified, then moved into place
- The previous KRL is archived before replacement
- A new KRL is verified to actually contain the revoked entry before the old one is replaced
- Active CA signing keys cannot be added to the KRL through the tool

## Host Certificate Installer (`ssh-host-ca-manager`)

- Never generates host keys
- Never modifies `sshd_config`
- Only installs to a path already configured as `HostCertificate` — refuses otherwise
- Validates certificate type, signing CA, principal, and validity before installing
- Backs up the existing certificate before any change
- Rolls back atomically on install failure, config test failure, or reload failure
- Uses `systemctl reload` (not restart) to avoid dropping active sessions
- Requires an independently supplied trusted CA bundle for signer verification — never trusts the certificate's own claimed signer

## What This Tool Does Not Do

- Does not protect against a root-level attacker on the CA machine itself
- Does not provide a tamper-proof audit trail (`events.log` is append-only but not signed)
- Does not manage sshd configuration on servers
- Does not automate certificate distribution — export bundles must be transferred manually
- Does not enforce certificate expiry on remote systems — that is sshd's responsibility
- Does not rotate CAs automatically — rotation is a deliberate operator process

## Recommendations

- Run the CA on a dedicated offline machine, powered on only when issuing or renewing certificates
- Encrypt CA private keys with a strong passphrase (`ssh-keygen -p -a 100`)
- Verify CA fingerprints out-of-band before distributing trust to servers
- Keep `events.log` and ship it to an external log store if tamper-evidence is required
- Restrict physical and logical access to the CA machine to named operators only
- Test a new SSH connection after every host certificate install before closing your existing session
