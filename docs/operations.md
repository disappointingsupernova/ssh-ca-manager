# Operations

## Interactive Menu

Run `ssh-ca-manager` with no arguments to enter the interactive menu:

```
  1) Sign new user key
  2) Sign new host key
  3) Renew user certificate
  4) Renew host certificate
  5) Certificate inventory
  6) CA health / key-pair verification
  7) Prepare a CA rotation
  8) Revocation management (KRL)
  9) Export public trust material
 10) Verify a detached CA signature
  0) Exit
```

On startup, items requiring attention (expiring, expired, revoked) are shown automatically.

## Non-Interactive Flags

```bash
ssh-ca-manager --inventory      # Full certificate inventory
ssh-ca-manager --attention      # Only certificates needing attention
ssh-ca-manager --ca-health      # Quick CA key health check
ssh-ca-manager --verify-ca      # Full CA health (prompts for passphrase)
ssh-ca-manager --export-trust   # Export public trust bundle
```

## Certificate Lifecycle

```mermaid
stateDiagram-v2
    [*] --> UNSIGNED : public key present, no cert
    UNSIGNED --> VALID : signed (option 1 or 2)
    VALID --> EXPIRING : within warn window
    VALID --> EXPIRED : validity elapsed
    EXPIRING --> VALID : renewed (option 3 or 4)
    EXPIRED --> VALID : renewed (option 3 or 4)
    VALID --> REVOKED : revoked (option 8)
    EXPIRING --> REVOKED : revoked (option 8)
    EXPIRED --> REVOKED : revoked (option 8)
```

### Sign a new key
Menu option **1** (user) or **2** (host). Provide a public key file or paste the key inline. The signed certificate is saved to `user_keys/` or `host_keys/`.

### Renew an existing certificate
Menu option **3** (user) or **4** (host). Selects from existing certificates, preserves the original key ID, principals, and extensions, and issues a new certificate with a fresh validity window. The old certificate is archived to `archive/`.

### Revoke a certificate or key
Menu option **8**. Two modes:
- **By serial** — revokes all certificates sharing that CA and serial
- **By public key** — revokes all certificates for that underlying key

The local KRL is updated atomically. Distribute the updated KRL to servers via `--export-trust`.

## Host Certificate Management (on managed servers)

The `ssh-host-ca-manager` runs on managed servers, not the CA machine.

```mermaid
sequenceDiagram
    participant CA as CA Machine
    participant SRV as Managed Server

    SRV->>CA: ssh-host-ca-manager request /etc/ssh/ssh_host_ed25519_key
    CA->>CA: Sign host public key (menu option 2)
    CA->>SRV: Transfer new-host-cert.pub + trust bundle
    SRV->>SRV: ssh-host-ca-manager install new-host-cert.pub ...
    SRV->>SRV: Validate cert (type, signer, principal, validity)
    SRV->>SRV: Backup old cert
    SRV->>SRV: Install atomically
    SRV->>SRV: sshd -t + systemctl reload
    SRV-->>SRV: Rollback if any step fails
```

### Audit current sshd trust state
```bash
ssh-host-ca-manager audit [trusted-host-ca.pub] [hostname]
```

### Derive a public key from a configured host private key
```bash
ssh-host-ca-manager request /etc/ssh/ssh_host_ed25519_key
```
Copy the output to the CA machine, sign it with `ssh-ca-manager` (option **2**), then bring the certificate back.

### Install a new host certificate
```bash
ssh-host-ca-manager install \
    new-host-cert.pub \
    /etc/ssh/ssh_host_ed25519_key-cert.pub \
    trusted-host-ca.pub \
    [hostname] \
    [host-krl]
```

The destination must already be configured as `HostCertificate` in sshd. The tool validates the certificate, backs up the old one, installs atomically, reloads sshd, and rolls back on any failure.

### Add a user CA for overlap rotation
```bash
ssh-host-ca-manager add-user-ca new-user-ca.pub SHA256:xxxx...
```

Appends the new CA to the existing `TrustedUserCAKeys` file. Never removes existing trust. Requires an independently obtained fingerprint pin.

## CA Rotation

```mermaid
flowchart TD
    A[Option 7: Prepare rotation] --> B[New candidate key generated\nin rotations/]
    B --> C[Overlap trust bundle created\nold + new CA public keys]
    C --> D[Distribute overlap bundle\nto all servers]
    D --> E[Both CAs trusted simultaneously]
    E --> F[Re-sign certificates\nwith new CA on renewal]
    F --> G[All certs re-signed\nand verified]
    G --> H[Retire old CA trust\nfrom servers manually]
```

1. Menu option **7** — generates a new candidate CA key in `rotations/` and produces an overlap trust bundle
2. Distribute the overlap bundle to servers (both old and new CA trusted simultaneously)
3. Re-sign certificates with the new CA as they come up for renewal
4. Once all certificates are re-signed and verified, retire the old CA trust from servers

The tool never automatically activates, revokes, or retires a CA — rotation is a deliberate operator process.

## Expiry Warnings

Certificates within `SSH_CA_WARN_DAYS` (default 30) of expiry are flagged as `EXPIRING` in the inventory and shown on startup. Renew them with option **3** or **4**.

## Audit Log

All issuance, renewal, revocation, rotation, and export events are appended to `$SSH_CA_DIR/events.log` in UTC. This is a local convenience log — it is not tamper-proof and should not be treated as a security audit trail.
