# Security

## Threat Model

The tool is designed for an **offline or air-gapped CA machine**. The main risks it addresses are:

- Accidental exposure of CA private key material
- Duplicate serial issuance, which would allow KRL bypass
- Symlink attacks against CA state files
- Race conditions from concurrent execution
- Malformed or malicious public keys being signed
- Signing against a mismatched or compromised CA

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

CA private keys are never displayed, exported, or passed through any code path that could leak them. On every startup the tool enforces `600` on private keys, `644` on public keys, `700` on the CA directory, and `700` on all managed subdirectories (`user_keys`, `host_keys`, `archive`, `rotations`, `exports`, `revocations`). Any symlink found in the CA directory causes an immediate abort.

## Input Validation

Public keys are checked against a strict regex before signing. Keys containing newlines, carriage returns, options prefixes, or certificate material are rejected outright. `ssh-keygen -l` is run as a secondary check on every validated key. After signing, the certificate's declared type and CA fingerprint are verified against what was expected before the file is committed to disk.

## Serial Integrity

A flock on `.ca-manager.lock` prevents two instances running at the same time. The serial high-water mark in `.last-serial` is written atomically via a temp file and `mv`. On each issuance, all certificates in `user_keys/`, `host_keys/`, and `archive/` are scanned to catch any manually issued certificates that may have advanced the counter. Serial zero is rejected for revocation as it would revoke by key ID rather than serial.

## KRL Management

KRL updates are staged, verified to contain the revoked entry, then moved atomically into place. The previous KRL is archived before replacement. Active CA signing keys are blocked from being added to the KRL.

## Host Certificate Installer

`ssh-host-ca-manager` will only install to a path already configured as `HostCertificate` in sshd and will refuse to generate host keys or modify `sshd_config`. Before installing, it validates the certificate type, signing CA, principal, and validity window. The existing certificate is backed up first. If the install, config test, or reload fails, the previous certificate is restored. `systemctl reload` is used rather than restart to avoid dropping active sessions. The signing CA is verified against an independently supplied trust bundle, not against the certificate's own claimed signer.

## Limitations

- A root-level attacker on the CA machine can bypass all controls
- `events.log` is append-only and unsigned; it is a convenience record, not a tamper-proof audit trail
- Certificate distribution is manual; the tool exports bundles but does not push them anywhere
- Certificate expiry is enforced by sshd on remote systems, not by this tool
- CA rotation requires manual steps throughout; nothing is automated

## Recommendations

- Keep the CA machine offline and power it on only when issuing or renewing certificates
- Protect CA private keys with a strong passphrase (`ssh-keygen -p -a 100`)
- Verify CA fingerprints out-of-band before distributing trust to servers
- Forward `events.log` to an external log store if tamper-evidence is a requirement
- Restrict access to the CA machine to named operators only
- Always test a new SSH connection after installing a host certificate before closing your existing session
