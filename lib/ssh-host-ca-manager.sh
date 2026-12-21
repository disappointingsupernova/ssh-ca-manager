#!/usr/bin/env bash
# Bonnyfields managed Linux SSH server companion.
# No CA private keys belong on managed servers.
set -Eeuo pipefail
umask 077
export LC_ALL=C TZ=UTC

fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
[[ $EUID == 0 ]] || fail "Run as root (sudo)."
for cmd in sshd ssh-keygen stat awk sed date flock mktemp; do
    command -v "$cmd" >/dev/null || fail "Missing command: $cmd"
done
exec 9>/run/ssh-host-ca-manager.lock
flock -n 9 || fail "Another host CA manager process is running."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

usage() {
    cat <<'EOF'
Usage:
  ssh-host-ca-manager.sh audit [trusted-host-ca.pub|bundle.pub] [hostname]
  ssh-host-ca-manager.sh request <configured-host-private-key>
  ssh-host-ca-manager.sh install <new-host-cert.pub> <configured-cert-path> <trusted-host-ca.pub|bundle.pub> [hostname] [host-krl]
  ssh-host-ca-manager.sh add-user-ca <new-user-ca.pub> <expected-SHA256-fingerprint>

audit: show effective sshd trust settings, host fingerprints and certificate
       metadata; optionally compare certificate signer to a trusted CA bundle.
request: derive/print a public key from an existing configured host private key.
install: replace ONLY an already-configured HostCertificate; validate signer,
         private-key match, principal, validity and optional local KRL.
         Backup the old certificate, test sshd config, reload active service;
         roll back if validation or reload fails.
         Never automatically change sshd configuration or generate host keys.
add-user-ca: append one independently fingerprint-pinned CA to the existing
             global TrustedUserCAKeys file (overlap rotation); never remove
             existing trust, overwrite the configuration or bootstrap trust.
Supply CA public keys obtained independently through a trusted channel.
EOF
}
action=${1:-audit}
[[ $action != --help && $action != -h ]] || { usage; exit 0; }
cfg=$(sshd -T) || fail "Cannot read effective sshd configuration (sshd -T failed)."

fingerprint() { ssh-keygen -l -E sha256 -f "$1" | awk 'NR==1 {print $2}'; }
configured() { awk -v key="$1" -v path="$2" '$1==key && $2==path {found=1} END{exit !found}' <<< "$cfg"; }

safe_private_key() {
    local f=$1 mode owner
    [[ -f $f && ! -L $f ]] || return 1
    read -r mode owner < <(stat -c '%a %u' -- "$f") || return 1
    [[ $mode =~ ^[0-7]{3,4}$ && $owner == 0 ]] || return 1
    (( (8#$mode & 077) == 0 ))
}
derive_public() {
    safe_private_key "$1" || return 1
    ssh-keygen -y -P '' -f "$1"
}
matching_host_key() {
    local f=$1 wanted key derived actual
    wanted=$(fingerprint "$f") || return 1
    [[ -n $wanted ]] || return 1
    while IFS= read -r key; do
        [[ -n $key ]] || continue
        derived=$(derive_public "$key" 2>/dev/null) || continue
        printf '%s\n' "$derived" > "$tmp/derived.pub"
        actual=$(fingerprint "$tmp/derived.pub") || continue
        if [[ $actual == "$wanted" ]]; then printf '%s\n' "$key"; return 0; fi
    done < <(awk '$1=="hostkey" {print $2}' <<< "$cfg")
    return 1
}
signer_fp() { awk '$1=="Signing" && $2=="CA:" {print $4; exit}' <<< "$1"; }
trusted_signer() {
    local bundle=$1 wanted=$2 line type blob
    [[ -f $bundle && -n $wanted ]] || return 1
    # One raw CA public key per line. Never treat a certificate or
    # a known_hosts line as a CA trust anchor.
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521))[[:blank:]]+[A-Za-z0-9+/]+={0,2}([[:blank:]].*)?$ ]] || continue
        printf '%s\n' "$line" > "$tmp/trust.pub"
        if [[ $(fingerprint "$tmp/trust.pub" 2>/dev/null) == "$wanted" ]]; then return 0; fi
    done < "$bundle"
    return 1
}
cert_dates() {
    local info=$1 validity start="" end="" now ep
    validity=$(sed -n 's/^[[:space:]]*Valid: *//p' <<< "$info")
    now=$(date +%s)
    cert_status=UNKNOWN
    if [[ $validity =~ ^from\ ([^\ ]+)\ to\ ([^\ ]+)$ ]]; then
        start=${BASH_REMATCH[1]}; end=${BASH_REMATCH[2]}
    elif [[ $validity == before\ * ]]; then end=${validity#before }
    elif [[ $validity == after\ * ]]; then start=${validity#after }
    elif [[ $validity != forever ]]; then return 1; fi
    if [[ -n $start ]]; then
        ep=$(date -d "$start" +%s) || return 1
        if (( ep > now )); then cert_status=NOT-YET-VALID; return 1; fi
    fi
    if [[ -n $end ]]; then
        ep=$(date -d "$end" +%s) || return 1
        if (( now >= ep )); then cert_status=EXPIRED; return 1; fi
        if (( ep-now <= 30*86400 )); then cert_status=EXPIRING; return 0; fi
    fi
    cert_status=VALID
}
has_principal() {
    local info=$1 expected=$2
    awk -v want="$expected" '
      /^[[:space:]]*Principals:/ {p=1; next}
      /^[[:space:]]*Critical Options:/ {p=0}
      p {sub(/^[[:space:]]+/, ""); if ($0==want) found=1}
      END{exit !found}
    ' <<< "$info"
}
default_hostname() { hostname -f 2>/dev/null || hostname; }

audit() {
    local ca=${1-} name=${2:-$(default_hostname)} key cert info public
    echo "Effective global sshd trust settings (UTC):"
    awk '$1 ~ /^(hostkey|hostcertificate|trustedusercakeys|revokedkeys|authorizedprincipalsfile|authorizedprincipalscommand|pubkeyauthentication|casignaturealgorithms)$/ {print}' <<< "$cfg"
    printf '\nConfigured host key pairs:\n'
    while IFS= read -r key; do
        printf '\n%s\n' "$key"
        if public=$(derive_public "$key" 2>/dev/null); then
            printf '%s\n' "$public" > "$tmp/host.pub"
            ssh-keygen -l -f "$tmp/host.pub"
            if [[ -f $key.pub ]]; then
                if [[ $(fingerprint "$tmp/host.pub") == "$(fingerprint "$key.pub" 2>/dev/null)" ]]; then
                    echo "PASS: private and public key match"
                else echo "CHECK: public key file differs from actual private key"; fi
            else echo "CHECK: public key file missing (can derive via request)"; fi
        else echo "CHECK: missing, unreadable, encrypted or unsafe private key"; fi
    done < <(awk '$1=="hostkey" {print $2}' <<< "$cfg")
    printf '\nConfigured certificates:\n'
    while IFS= read -r cert; do
        [[ -n $cert && $cert != none ]] || continue
        printf '\n%s\n' "$cert"
        if ! info=$(ssh-keygen -L -f "$cert" 2>/dev/null); then echo "CHECK: missing or invalid certificate"; continue; fi
        cert_dates "$info" || :
        [[ $(awk '$1=="Type:" {print $3; exit}' <<< "$info") == host ]] || echo "CHECK: not a host certificate"
        printf '  %s\n%s\n' "$cert_status" "$info"
        if key=$(matching_host_key "$cert"); then echo "PASS: matches configured private host key $key"
        else echo "CHECK: no matching configured private host key"; fi
        if has_principal "$info" "$name"; then echo "PASS: principal $name present"; else echo "CHECK: hostname principal $name absent"; fi
        if [[ -n $ca ]]; then
            if trusted_signer "$ca" "$(signer_fp "$info")"; then echo "PASS: signer fingerprint matches supplied trusted CA"
            else echo "CHECK: signing CA not in supplied trust bundle"; fi
        else echo "CHECK: no independent host CA supplied for signer comparison"; fi
    done < <(awk '$1=="hostcertificate" {print $2}' <<< "$cfg")
    printf '\nConfigured user CA trust and local user revocation file:\n'
    local trust krl
    trust=$(awk '$1=="trustedusercakeys" {print $2; exit}' <<< "$cfg")
    krl=$(awk '$1=="revokedkeys" {print $2; exit}' <<< "$cfg")
    if [[ -n $trust && $trust != none ]]; then
        ssh-keygen -l -E sha256 -f "$trust" || echo "CHECK: Cannot read user CA trust file"
    else echo "No global TrustedUserCAKeys configured"; fi
    if [[ -n $krl && $krl != none ]]; then
        [[ -r $krl ]] && ssh-keygen -Q -l -f "$krl" || echo "CHECK: unreadable KRL or plain-text RevokedKeys file (review manually)"
    fi
    sshd -t && echo "PASS: sshd configuration test" || echo "CHECK: sshd configuration validation failed"
    echo "Audit is local only; it does not prove a remote SSH authentication succeeds."
}

# Append a new user CA for planned overlap, never replace/remove the old CA.
add_user_ca() {
    [[ $# == 2 ]] || { usage; exit 2; }
    local candidate=$1 expected=$2 path mode owner line actual parent backup stage confirm appended
    [[ $expected == SHA256:* && -f $candidate ]] || fail "Supply an independently obtained SHA256 fingerprint and the candidate public key file."
    line=$(cat -- "$candidate")
    [[ $line != *$'\n'* && $line =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521))[[:blank:]]+[A-Za-z0-9+/]+={0,2}([[:blank:]].*)?$ ]] || fail "Provide exactly one raw OpenSSH CA public key."
    printf '%s\n' "$line" > "$tmp/new-ca.pub"
    actual=$(fingerprint "$tmp/new-ca.pub") || fail "Invalid CA public key."
    [[ $actual == "$expected" ]] || fail "CA fingerprint does not match independently obtained pin."
    path=$(awk '$1=="trustedusercakeys" {print $2; exit}' <<< "$cfg")
    [[ $path == /* && -f $path && ! -L $path ]] || fail "No existing regular global TrustedUserCAKeys file. Initial configuration requires deliberate manual setup."
    parent=$(dirname -- "$path")
    [[ -d $parent && ! -L $parent && $(stat -c %u "$parent") == 0 ]] || fail "Unsafe trust directory."
    mode=$(stat -c %a "$parent")
    (( (8#$mode & 022) == 0 )) || fail "Trust directory is group/world writable."
    read -r mode owner < <(stat -c '%a %u' -- "$path")
    [[ $owner == 0 ]] && (( (8#$mode & 022) == 0 )) || fail "Trust file ownership or mode is unsafe."
    if trusted_signer "$path" "$expected"; then echo "The CA is already present. No changes."; return 0; fi
    sshd -t || fail "Existing sshd configuration fails validation."
    printf 'Append CA %s to %s\nExisting trust is retained. Verify the supplied fingerprint independently.\n' "$expected" "$path"
    read -r -p 'Type ADD-TRUST to proceed: ' confirm
    [[ $confirm == ADD-TRUST ]] || { echo "Cancelled."; return 0; }
    backup=$(mktemp -d "/root/ssh-trust-backup-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
    cp -p -- "$path" "$backup/previous-trusted-user-ca.pub"
    stage=$(mktemp "$parent/.ssh-ca-trust.XXXXXXXX")
    cp -p -- "$path" "$stage"
    printf '\n%s\n' "$line" >> "$stage"
    trusted_signer "$stage" "$expected" || fail "Staged trust file validation failed."
    restore_trust() {
        local restore
        restore=$(mktemp "$parent/.ssh-ca-restore.XXXXXXXX") || return 1
        cp -p -- "$backup/previous-trusted-user-ca.pub" "$restore" &&
            mv -T -- "$restore" "$path" && sshd -t
    }
    trap 'restore_trust || echo "Manual recovery required" >&2; exit 130' INT
    trap 'restore_trust || echo "Manual recovery required" >&2; exit 143' TERM
    if ! mv -T -- "$stage" "$path" || ! sshd -t; then
        restore_trust || fail "Manual recovery required; backup: $backup"
        fail "Validation failed, previous trust restored."
    fi
    trap 'exit 130' INT
    trap 'exit 143' TERM
    # TrustedUserCAKeys is a file read for authentication, not a changed
    # sshd setting; do not bounce the daemon just to append a public key.
    printf 'CA added to %s; old trust retained. Backup: %s\n' "$path" "$backup"
    echo "Test a fresh login using a certificate from the new CA before retiring old trust."
}

install_certificate() {
    [[ $# -ge 3 && $# -le 5 ]] || { usage; exit 2; }
    local source=$1 dest=$2 ca=$3 name=${4:-$(default_hostname)} krl=${5-}
    local info matching service="" unit count=0 backup stage parent confirm rc had_old=0
    [[ -f $source && -f $ca ]] || fail "Missing candidate certificate or independent trusted CA bundle."
    [[ $dest == /* && ! -L $dest ]] || fail "Destination must be an absolute, non-symlink path."
    configured hostcertificate "$dest" || fail "$dest is not already configured as a HostCertificate; no SSH configuration will be changed."
    parent=$(dirname -- "$dest")
    [[ -d $parent && ! -L $parent && $(stat -c %u "$parent") == 0 ]] || fail "Unsafe destination directory."
    local parent_mode
    parent_mode=$(stat -c '%a' "$parent")
    (( (8#$parent_mode & 022) == 0 )) || fail "Destination directory is group/world writable."
    # Stage a snapshot before checking, so the verified bytes are the bytes installed.
    cp -- "$source" "$tmp/candidate.pub"
    info=$(ssh-keygen -L -f "$tmp/candidate.pub") || fail "Invalid certificate."
    [[ $(awk '$1=="Type:" {print $3; exit}' <<< "$info") == host ]] || fail "Candidate is not a host certificate."
    trusted_signer "$ca" "$(signer_fp "$info")" || fail "Signing CA fingerprint does not match the independently supplied trust bundle."
    matching=$(matching_host_key "$tmp/candidate.pub") || fail "Candidate does not match any actual configured private host key."
    has_principal "$info" "$name" || fail "Candidate lacks the exact hostname principal $name."
    cert_dates "$info" || fail "Candidate certificate is $cert_status."
    [[ $cert_status != EXPIRING ]] || fail "Candidate expires within 30 days; issue a fresh certificate."
    if [[ -n $krl ]]; then
        [[ -f $krl ]] && ssh-keygen -Q -l -f "$krl" >/dev/null || fail "Host KRL is missing or invalid."
        ssh-keygen -Q -f "$krl" "$tmp/candidate.pub" >/dev/null || fail "Candidate is revoked or KRL query failed."
    else echo "NOTICE: No host KRL supplied; revocation has not been checked."; fi
    sshd -t || fail "Existing sshd configuration fails validation; resolve this first."
    command -v systemctl >/dev/null || fail "This installer requires systemd."
    for unit in ssh.service sshd.service; do
        if systemctl is-active --quiet "$unit"; then
            # Debian/Ubuntu may expose ssh.service and sshd.service as aliases.
            local id
            id=$(systemctl show -p Id --value "$unit")
            if [[ -z $service || $service != "$id" ]]; then service=$id; ((count+=1)); fi
        fi
    done
    (( count == 1 )) && [[ -n $service ]] || fail "Could not unambiguously identify one active SSH service."
    printf '\n%s\nMatched host key: %s\nDestination: %s\nReload: %s\n' "$info" "$matching" "$dest" "$service"
    echo "Keep your current SSH session open and have console access available."
    read -r -p 'Type INSTALL to proceed: ' confirm
    [[ $confirm == INSTALL ]] || { echo "Cancelled."; return 0; }
    backup=$(mktemp -d "/root/ssh-cert-backup-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
    if [[ -e $dest ]]; then
        [[ -f $dest && ! -L $dest ]] || fail "Unsafe existing destination."
        cp -p -- "$dest" "$backup/previous-cert.pub"
        had_old=1
    fi
    stage=$(mktemp "$parent/.ssh-cert-manager.XXXXXXXX")
    install -o root -g root -m 644 -- "$tmp/candidate.pub" "$stage"
    rollback() {
        local reason=$1 restore
        echo "ROLLBACK: $reason" >&2
        if (( had_old )); then
            restore=$(mktemp "$parent/.ssh-cert-restore.XXXXXXXX") || return 1
            cp -p -- "$backup/previous-cert.pub" "$restore" && mv -T -- "$restore" "$dest" || return 1
        else rm -f -- "$dest" || return 1; fi
        sshd -t && systemctl reload "$service" || return 1
        return 0
    }
    # Only use a reload, never a restart. Restore on explicit failure or
    # interrupt during the critical install/reload window.
    trap 'rollback "Interrupted" || echo "Manual recovery required" >&2; exit 130' INT
    trap 'rollback "Terminated" || echo "Manual recovery required" >&2; exit 143' TERM
    if ! mv -T -- "$stage" "$dest" || ! sshd -t || ! systemctl reload "$service" || ! systemctl is-active --quiet "$service"; then
        rollback "Install/config test/reload failed" || fail "Rollback requires manual recovery; backup: $backup"
        fail "Installation failed; previous certificate restored."
    fi
    trap 'exit 130' INT
    trap 'exit 143' TERM
    printf '\nInstalled %s\nBackup: %s\n' "$dest" "$backup"
    echo "Test a NEW SSH connection from a client that trusts the host CA before closing this session."
}

case "$action" in
    audit) shift; [[ $# -le 2 ]] || { usage; exit 2; }; audit "$@" ;;
    request)
        [[ $# == 2 ]] || { usage; exit 2; }
        configured hostkey "$2" || fail "Not an effective configured HostKey."
        derive_public "$2" || fail "Could not safely derive raw public key."
        ;;
    install) shift; install_certificate "$@" ;;
    add-user-ca) shift; add_user_ca "$@" ;;
    *) usage; exit 2 ;;
esac
