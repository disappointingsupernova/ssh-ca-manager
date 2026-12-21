#!/usr/bin/env bash
# OpenSSH CA manager — run on the offline CA.
set -u
set -o pipefail
umask 077
export LC_ALL=C
export TZ=UTC

# Load config: first match wins. Wrappers may have already sourced this.
for _cfg in \
    "/etc/ssh-ca-manager/config" \
    "${HOME}/.ssh-ca-manager/config" \
    "/opt/ssh-ca-manager/.env"; do
    if [[ -f $_cfg && ! -L $_cfg ]]; then
        # shellcheck source=/dev/null
        source "$_cfg"
        break
    fi
done
unset _cfg

WARN_DAYS="${SSH_CA_WARN_DAYS:-30}"
[[ $WARN_DAYS =~ ^(0|[1-9][0-9]{0,3})$ ]] && (( WARN_DAYS <= 3650 )) || {
    echo "SSH_CA_WARN_DAYS must be an integer between 0 and 3650." >&2; exit 1;
}

CA_NAME="${SSH_CA_NAME:-bonnyfields}"
CA_KRL_NAME="${SSH_CA_KRL_NAME:-${CA_NAME}.krl}"
CA_DIR="${SSH_CA_DIR:-/root/ssh-ca}"
cd -- "$CA_DIR" || exit 1
for cmd in ssh-keygen flock awk sed find date mktemp stat sha256sum; do
    command -v "$cmd" >/dev/null || { echo "Missing command: $cmd" >&2; exit 1; }
done
CA_DIR=$(pwd -P)
# Enforce secure permissions on CA_DIR itself.
read -r _mode _owner < <(stat -c '%a %u' -- .)
[[ $_owner == "$EUID" ]] || { echo "CA directory not owned by current user" >&2; exit 1; }
if (( (8#$_mode & 077) != 0 )); then
    chmod 700 . || { echo "Failed to secure CA directory permissions" >&2; exit 1; }
fi
unset _mode _owner
# Enforce secure permissions on CA key files if they exist.
for _key in "${CA_NAME}_ssh_user_ca" "${CA_NAME}_ssh_host_ca"; do
    [[ -f $_key ]] && chmod 600 -- "$_key" || true
    [[ -f $_key.pub ]] && chmod 644 -- "$_key.pub" || true
done
unset _key
# Never follow symlinked managed directories or the lock file.
for dir in user_keys host_keys archive rotations exports revocations; do
    [[ ! -L $dir ]] || { echo "Unsafe symlink: $dir" >&2; exit 1; }
    mkdir -p -- "$dir" || exit 1
    chmod 700 -- "$dir" || { echo "Failed to secure directory: $dir" >&2; exit 1; }
    read -r mode owner < <(stat -c '%a %u' -- "$dir")
    [[ $mode =~ ^[0-7]{3,4}$ && $owner == "$EUID" ]] && (( (8#$mode & 022) == 0 )) || {
        echo "Unsafe managed directory ownership/mode: $dir" >&2; exit 1;
    }
done
[[ ! -L revocations/archive && ! -L .ca-manager.lock && ! -L .last-serial && ! -L events.log ]] || {
    echo "Unsafe symlink in CA state" >&2; exit 1;
}
mkdir -p revocations/archive || exit 1
KRL="revocations/${CA_KRL_NAME}"

# Prevent two instances of the manager issuing the same serial.
exec 9>.ca-manager.lock
flock -n 9 || { echo "Another CA manager is running." >&2; exit 1; }
work=$(mktemp -d .ca-manager.XXXXXXXX) || exit 1
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

ask() {
    local prompt=$1 default=${2-}
    if [[ -n $default ]]; then printf '%s [%s]: ' "$prompt" "$default" >&2
    else printf '%s: ' "$prompt" >&2; fi
    IFS= read -r REPLY || exit 0
    REPLY=${REPLY:-$default}
}

error() { printf '\nError: %s\n' "$*" >&2; }

# Local activity record; it is not a tamper-proof external audit trail.
audit_event() {
    local action=$1 item
    shift
    {
        printf '%s %s' "$(date -u +%FT%TZ)" "$action"
        for item in "$@"; do printf ' %q' "$item"; done
        printf '\n'
    } >> events.log || echo "WARNING: operation completed but local audit log write failed." >&2
}

# Detect existing serials, including certificates issued by hand.
# The stored high-water mark also covers deleted and failed issuances.
next_serial() {
    local max=1 n cert
    if [[ -f .last-serial ]]; then
        IFS= read -r n < .last-serial || return 1
        [[ $n =~ ^[1-9][0-9]{0,14}$ ]] || { error "Invalid .last-serial"; return 1; }
        max=$n
    fi
    while IFS= read -r -d '' cert; do
        n=$(ssh-keygen -L -f "$cert" 2>/dev/null | awk '$1=="Serial:" {print $2; exit}') || continue
        if [[ $n =~ ^[0-9]+$ ]]; then
            if [[ ! $n =~ ^(0|[1-9][0-9]{0,14})$ ]]; then
                error "Serial outside supported range in $cert"; return 1
            fi
            (( n > max )) && max=$n
        fi
    done < <(find user_keys host_keys archive -type f -name '*-cert.pub' -print0)
    [[ $max -lt 999999999999999 ]] || { error "Serial range exhausted"; return 1; }
    serial=$((max + 1))
    printf '%s\n' "$serial" > "$work/serial" &&
        mv -- "$work/serial" .last-serial || return 1
}

choose_type() {
    case "$1" in
        user) folder=user_keys; ca="${CA_NAME}_ssh_user_ca"; type_args=() ;;
        host) folder=host_keys; ca="${CA_NAME}_ssh_host_ca"; type_args=(-h) ;;
    esac
    ca_files_safe "$ca" || return 1
    safe_owner_mode . 077 || { error "CA directory must be owner-only"; return 1; }
    local other
    [[ $1 == user ]] && other="${CA_NAME}_ssh_host_ca.pub" || other="${CA_NAME}_ssh_user_ca.pub"
    if [[ -f $other && $(fingerprint "$ca.pub") == "$(fingerprint "$other")" ]]; then
        error "User and host CAs must have distinct keys"; return 1
    fi
}

# Accept exactly one raw OpenSSH public key; never import a private key,
# an authorised_keys entry with options, or another SSH certificate.
validate_key() {
    local line
    line=$(cat -- "$1") || return 1
    line=${line%$'\r'}
    [[ $line != *$'\n'* ]] || return 1
    [[ $line =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:blank:]]+[A-Za-z0-9+/]+={0,2}([[:blank:]].*)?$ ]] || return 1
    printf '%s\n' "$line" > "$work/validated.pub" || return 1
    ssh-keygen -l -f "$work/validated.pub" >/dev/null 2>&1
}

fingerprint() { ssh-keygen -l -E sha256 -f "$1" | awk '{print $2; exit}'; }

# CA health: inspect actual files and public fingerprints. Never display
# private key material or ask for a passphrase in non-interactive mode.
safe_owner_mode() {
    local path=$1 mask=$2 mode owner
    [[ -e $path && ! -L $path ]] || return 1
    read -r mode owner < <(stat -c '%a %u' -- "$path") || return 1
    [[ $mode =~ ^[0-7]{3,4}$ && $owner == "$EUID" ]] || return 1
    (( (8#$mode & mask) == 0 ))
}

ca_files_safe() {
    local path=$1
    [[ -f $path && -f $path.pub ]] &&
        safe_owner_mode "$path" 077 &&
        safe_owner_mode "$path.pub" 022 &&
        validate_key "$path.pub" || {
        error "Missing, unsafe or invalid CA files: $path and $path.pub (private key must be owner-only)."
        return 1
    }
}

verify_pair() {
    local path=$1 mode=${2:-quick} derived expected result
    ca_files_safe "$path" || return 1
    expected=$(fingerprint "$path.pub") || return 1
    if [[ $mode == interactive ]]; then
        derived=$(ssh-keygen -y -f "$path") || return 2
    else
        derived=$(ssh-keygen -y -P '' -f "$path" 2>/dev/null) || return 2
    fi
    printf '%s\n' "$derived" > "$work/derived-ca.pub" || return 1
    result=$(fingerprint "$work/derived-ca.pub") || return 1
    [[ -n $result && $result == "$expected" ]]
}

ca_health() {
    local mode=${1:-quick} kind path rc result status=0 user_fp host_fp
    printf '\nCA health (UTC)\n'
    if safe_owner_mode . 077; then
        echo "  PASS: CA directory owned by current user and owner-only"
    else
        echo "  FAIL: CA directory ownership/permissions (expected owner-only, e.g. 700)"
        status=1
    fi
    for kind in user host; do
        path="${CA_NAME}_ssh_${kind}_ca"
        printf '\n%s CA: %s\n' "$kind" "$path"
        if ! ca_files_safe "$path"; then status=1; continue; fi
        printf '  PASS: CA file ownership and permissions\n'
        stat -c '  %n: mode=%a owner=%U last modified=%y' -- "$path" "$path.pub"
        printf '  Public key: %s\n' "$(ssh-keygen -l -E sha256 -f "$path.pub")"
        verify_pair "$path" "$mode"; rc=$?
        case "$rc" in
            0) echo "  PASS: Private key matches public key" ;;
            2)
                if [[ $mode == quick ]]; then echo "  CHECK: Private key encrypted or unreadable; use full verification to unlock and check it."
                    [[ $status == 1 ]] || status=2
                else echo "  FAIL: Could not read private key"; status=1; fi ;;
            *) echo "  FAIL: Private/public key consistency check failed"; status=1 ;;
        esac
        if [[ -f $path.pub.sig ]]; then
            printf '  Detached signature found: %s.pub.sig (not automatically trusted or verified)\n' "$path"
        fi
        echo "  Expiry: none inherent to an OpenSSH CA key; rotation is an operator policy."
    done
    user_fp=$(fingerprint "${CA_NAME}_ssh_user_ca.pub" 2>/dev/null) || user_fp=""
    host_fp=$(fingerprint "${CA_NAME}_ssh_host_ca.pub" 2>/dev/null) || host_fp=""
    if [[ -n $user_fp && $user_fp == "$host_fp" ]]; then
        echo "  FAIL: User and host CA fingerprints are identical"; status=1
    fi
    if [[ -e $KRL ]]; then
        if ssh-keygen -Q -l -f "$KRL" >/dev/null 2>&1; then
            echo "  PASS: Local revocation list is readable"
        else echo "  FAIL: Local revocation list is invalid"; status=1; fi
    else echo "  No local KRL has been created yet."; fi
    return "$status"
}

# Explicit trust anchor export: only public keys, never private keys.
export_trust() {
    local kind path dest
    for kind in user host; do
        path="${CA_NAME}_ssh_${kind}_ca.pub"
        validate_key "$path" || { error "Cannot export invalid/missing $path"; return 1; }
    done
    dest=$(mktemp -d "exports/trust-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX") || return 1
    cp -- "${CA_NAME}_ssh_user_ca.pub" "${CA_NAME}_ssh_host_ca.pub" "$dest/" || return 1
    if [[ -f $KRL ]]; then
        ssh-keygen -Q -l -f "$KRL" >/dev/null || return 1
        cp -- "$KRL" "$dest/" || return 1
    fi
    (cd "$dest" || exit 1
        files=(*.pub)
        [[ ! -f ${CA_KRL_NAME} ]] || files+=("${CA_KRL_NAME}")
        sha256sum -- "${files[@]}" > SHA256SUMS
    ) || return 1
    chmod 644 -- "$dest"/* || return 1
    audit_event EXPORT "$dest"
    printf '\nPublic trust material saved in %s/%s\n' "$CA_DIR" "$dest"
    echo "Transfer only these public files via your authenticated distribution process."
}

# Generate a new key pair without replacing or revoking the current CA.
# Exports a public overlap bundle for planned trust rollout.
prepare_rotation() {
    local kind path candidate dest alg
    safe_owner_mode . 077 || { error "CA directory must be owner-only"; return 1; }
    local -a algo_args
    ask 'CA to prepare for rotation (user/host)'
    kind=$REPLY
    [[ $kind == user || $kind == host ]] || { error "Choose user or host"; return 1; }
    path="${CA_NAME}_ssh_${kind}_ca"
    ca_files_safe "$path" || return 1
    local default_algo
    case "$(awk '{print $1}' "$path.pub")" in
        ssh-ed25519) default_algo=ed25519 ;;
        ecdsa-sha2-nistp384) default_algo=ecdsa384 ;;
        ecdsa-sha2-nistp521) default_algo=ecdsa521 ;;
        ssh-rsa) default_algo=rsa4096 ;;
        *) default_algo=ecdsa384 ;;
    esac
    ask 'New CA algorithm (ed25519/ecdsa384/ecdsa521/rsa4096)' "$default_algo"
    alg=$REPLY
    case "$alg" in
        ed25519) algo_args=(-t ed25519) ;;
        ecdsa384) algo_args=(-t ecdsa -b 384) ;;
        ecdsa521) algo_args=(-t ecdsa -b 521) ;;
        rsa4096) algo_args=(-t rsa -b 4096) ;;
        *) error "Unsupported algorithm"; return 1 ;;
    esac
    printf '\nCurrent CA: %s\n' "$(fingerprint "$path.pub")"
    echo "A new candidate will be generated in rotations/; the active CA is NOT changed."
    echo "Choose a strong passphrase when ssh-keygen asks."
    ask 'Prepare replacement CA? (y/N)' n
    [[ $REPLY == [yY] ]] || return 0
    dest=$(mktemp -d "rotations/${kind}-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX") || return 1
    candidate="$dest/$path"
    ssh-keygen "${algo_args[@]}" -a 100 -C "${CA_NAME}-ssh-${kind}-ca-$(date +%Y)" -f "$candidate" || {
        error "Key generation failed. Review candidate directory $dest"; return 1
    }
    ca_files_safe "$candidate" || return 1
    # Require encrypted staged keys before publishing the overlap bundle.
    if ssh-keygen -y -P '' -f "$candidate" >/dev/null 2>&1; then
        error "Candidate is not encrypted. No trust bundle created. Encrypt it with ssh-keygen -p -a 100 -f '$candidate'."
        return 1
    fi
    echo "Re-enter the new passphrase to verify the generated pair."
    verify_pair "$candidate" interactive || { error "Candidate verification failed"; return 1; }
    printf '%s\n' "$(fingerprint "$candidate.pub")" > "$dest/new-fingerprint.txt"
    cat -- "$path.pub" "$candidate.pub" > "$dest/overlap-trust.pub" || return 1
    chmod 644 -- "$dest/overlap-trust.pub" "$dest/new-fingerprint.txt"
    printf '\nPrepared: %s/%s\nCandidate fingerprint: %s\n' "$CA_DIR" "$dest" "$(fingerprint "$candidate.pub")"
    audit_event PREPARE_ROTATION "$kind" "$dest" "$(fingerprint "$candidate.pub")"
    if [[ $kind == user ]]; then
        printf 'Overlap bundle: %s/overlap-trust.pub (two raw user CA keys for TrustedUserCAKeys).\n' "$dest"
    else
        printf 'Overlap bundle: %s/overlap-trust.pub (convert each raw key to a scoped @cert-authority known_hosts entry on clients).\n' "$dest"
    fi
    echo "Verify both CA fingerprints over a trusted channel, test access, then plan the cutover."
    echo "Do not copy the candidate private key to clients or servers."
    echo "No automatic activation, revocation or retirement has taken place."
}

# Verify an existing SSH detached signature only against an independently
# trusted allowed_signers file, supplied by the operator.
verify_detached() {
    local data sig signers identity namespace
    ask 'Signed file path' "${CA_NAME}_ssh_user_ca.pub"; data=$REPLY
    ask 'Signature path' "$data.sig"; sig=$REPLY
    [[ -f $data && -f $sig ]] || { error "Missing signed file/signature"; return 1; }
    [[ $(head -n1 -- "$sig") == '-----BEGIN SSH SIGNATURE-----' ]] || {
        error "Not an OpenSSH detached signature. For GPG or another format use its own verifier."; return 1
    }
    ask 'Independently trusted allowed_signers file'; signers=$REPLY
    [[ -f $signers ]] || { error "Missing allowed_signers file"; return 1; }
    ask 'Expected signer identity'; identity=$REPLY
    ask 'Signature namespace'; namespace=$REPLY
    [[ -n $identity && -n $namespace ]] || { error "Signer identity and namespace required"; return 1; }
    ssh-keygen -Y verify -f "$signers" -I "$identity" -n "$namespace" -s "$sig" < "$data"
}

# Return 0 if not locally revoked, 1 if revoked, 2 if any other error.
krl_query() {
    local f=$1 list=${2:-$KRL} out rc
    [[ -e $list ]] || return 0
    [[ -f $list && ! -L $list ]] && ssh-keygen -Q -l -f "$list" >/dev/null 2>&1 || return 2
    out=$(ssh-keygen -Q -f "$list" "$f" 2>&1); rc=$?
    if (( rc == 0 )); then return 0; fi
    [[ $out == *': REVOKED'* ]] && return 1
    return 2
}

require_not_revoked() {
    local rc
    krl_query "$1"; rc=$?
    case $rc in
        0) return 0 ;;
        1) error "Locally revoked: $1. Refusing to sign/renew."; return 1 ;;
        *) error "KRL validation/query failed. Refusing to sign/renew."; return 1 ;;
    esac
}

manage_revocation() {
    local action f info n staged="$work/revoked.krl" rc backup ca_fp selected_fp signer candidate fields oldversion version
    safe_owner_mode . 077 || { error "CA directory must be owner-only"; return 1; }
    printf '\n1) Revoke a single certificate (serial)\n2) Revoke a raw public key (all certificates for that key)\n3) List local revocations\n0) Cancel\n'
    ask 'Choice'; action=$REPLY
    case "$action" in
        0) return 0 ;;
        3) [[ -f $KRL ]] && ssh-keygen -Q -l -f "$KRL" || echo "No readable local KRL"; return ;;
        1|2) ;;
        *) return 1 ;;
    esac
    ask 'Path to certificate or raw public key'; f=$REPLY
    [[ -f $f ]] || { error "File not found"; return 1; }
    if [[ $action == 1 ]]; then
        info=$(ssh-keygen -L -f "$f") || { error "Not an SSH certificate"; return 1; }
        n=$(awk '$1=="Serial:" {print $2; exit}' <<< "$info")
        [[ $n =~ ^[1-9][0-9]*$ ]] || { error "Serial zero is not supported (would revoke by key ID)"; return 1; }
        printf '%s\n' "$info"
        signer=$(awk '$1=="Signing" && $2=="CA:" {print $4; exit}' <<< "$info")
        echo "This revokes every certificate with the same signing CA and serial."
        echo "Existing local files sharing that CA and serial:"
        while IFS= read -r -d '' candidate; do
            fields=$(ssh-keygen -L -f "$candidate" 2>/dev/null | awk '$1=="Signing" && $2=="CA:" {ca=$4} $1=="Serial:" {n=$2} END {print ca, n}') || continue
            if [[ $fields == "$signer $n" ]]; then printf '  %s\n' "$candidate"; fi
        done < <(find user_keys host_keys archive -type f -name '*-cert.pub' -print0)
        echo "Certificates sharing this serial outside the local archive would also be revoked."
    else
        validate_key "$f" || { error "Provide a raw public key, not a certificate"; return 1; }
        ssh-keygen -l -f "$f" || return 1
        selected_fp=$(fingerprint "$f") || return 1
        for ca_fp in "${CA_NAME}_ssh_user_ca.pub" "${CA_NAME}_ssh_host_ca.pub"; do
            if [[ -f $ca_fp && $selected_fp == "$(fingerprint "$ca_fp")" ]]; then
                error "Refusing to revoke an active CA signing key. Follow a controlled CA compromise/rotation procedure."
                return 1
            fi
        done
        echo "All authentication using this underlying public key, including its certificates, will be revoked."
    fi
    krl_query "$f"; rc=$?
    case $rc in
        1) echo "Already revoked in the local KRL."; return 0 ;;
        2) error "Local KRL is unreadable; refusing to overwrite"; return 1 ;;
    esac
    ask 'Type REVOKE to confirm (not reversible through this tool)'
    [[ $REPLY == REVOKE ]] || { echo "Cancelled."; return 0; }
    rm -f -- "$staged"
    version=$(date +%s)
    if [[ -f $KRL ]]; then
        oldversion=$(ssh-keygen -Q -l -f "$KRL" | awk '$1=="#" && $2=="KRL" && $3=="version" {print $4; exit}') || return 1
        [[ $oldversion =~ ^(0|[1-9][0-9]{0,14})$ ]] || { error "Unexpected KRL version"; return 1; }
        (( version > oldversion )) || version=$((oldversion+1))
        cp -- "$KRL" "$staged" && ssh-keygen -k -u -z "$version" -f "$staged" "$f" || return 1
    else
        ssh-keygen -k -z "$version" -f "$staged" "$f" || return 1
    fi
    krl_query "$f" "$staged"; rc=$?
    [[ $rc == 1 ]] || { error "New KRL did not verify as revoked; old KRL unchanged"; return 1; }
    if [[ -f $KRL ]]; then
        backup=$(mktemp "revocations/archive/krl-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX") || return 1
        cp -- "$KRL" "$backup" || return 1
    fi
    chmod 644 "$staged" && mv -- "$staged" "$KRL" || return 1
    audit_event REVOKE "$action" "$f" "$(fingerprint "$f")"
    printf '\nUpdated local KRL: %s/%s\n' "$CA_DIR" "$KRL"
    echo "Distribute this KRL to configured RevokedKeys (servers) or RevokedHostKeys (clients)."
    echo "It does not affect any remote system until securely deployed there."
}

valid_stem() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._@-]{0,95}$ && $1 != *-cert ]]; }
valid_principals() { [[ $1 =~ ^[A-Za-z0-9_][A-Za-z0-9_.@-]*(,[A-Za-z0-9_][A-Za-z0-9_.@-]*)*$ ]]; }

show_result() {
    printf '\nSaved certificate: %s/%s\n\n' "$CA_DIR" "$cert"
    ssh-keygen -L -f "$cert"
    printf '\nCopy the entire certificate line below to the client/host:\n\n'
    cat -- "$cert"
    printf '\n'
}

issue() {
    local staged="$work/request.pub" result="$work/request-cert.pub"
    local oldserial="" backup="" actual_ca
    require_not_revoked "$ca.pub" || return 1
    require_not_revoked "$staged" || return 1
    if [[ -e $cert ]]; then require_not_revoked "$cert" || return 1; fi

    printf '\nCA:         %s\nKey:        %s\nIdentity:   %s\nPrincipals: %s\nValidity:   %s\n' \
        "$ca" "$pub" "$key_id" "$principals" "$validity"
    printf 'Fingerprint: %s\n' "$(fingerprint "$staged")"
    ask 'Sign certificate? (y/N)' 'n'
    [[ $REPLY == [yY] ]] || { echo "Cancelled."; return 0; }

    next_serial || { error "Could not reserve serial"; return 1; }
    rm -f -- "$result"
    if ! ssh-keygen -s "$ca" "${type_args[@]}" -I "$key_id" -n "$principals" \
        -V "$validity" -z "$serial" "${options[@]}" "$staged"; then
        error "Signing failed (reserved serial $serial will not be reused)."
        return 1
    fi

    # Check the issued certificate against the expected CA and key.
    actual_ca=$(ssh-keygen -L -f "$result" | awk '$1=="Signing" && $2=="CA:" {print $4; exit}') || return 1
    [[ $actual_ca == "$(fingerprint "$ca.pub")" &&
       $(fingerprint "$result") == "$(fingerprint "$staged")" ]] || {
        error "Certificate does not match the expected CA or public key"; return 1;
    }

    if [[ -e $cert ]]; then
        oldserial=$(ssh-keygen -L -f "$cert" | awk '$1=="Serial:" {print $2; exit}') || return 1
        [[ $oldserial =~ ^[0-9]+$ ]] || return 1
        mkdir -p -- "archive/$folder/$stem" || return 1
        backup="archive/$folder/$stem/${oldserial}-$(date -u +%Y%m%dT%H%M%SZ)-cert.pub"
        [[ ! -e $backup ]] || { error "Archive already exists: $backup"; return 1; }
        cp -- "$cert" "$backup" || return 1
    fi

    if [[ ! -e $pub ]]; then
        cp -- "$staged" "$pub" || return 1
        chmod 644 -- "$pub" || return 1
    fi
    chmod 644 -- "$result" && mv -- "$result" "$cert" || return 1
    [[ -z $backup ]] || printf 'Previous certificate archived: %s\n' "$backup"
    audit_event ISSUE "$cert" "$serial" "$key_id" "$principals" "$(fingerprint "$ca.pub")"
    show_result
}

sign_new() {
    choose_type "$1" || return 1
    local input source default_stem
    printf '\nEnter an existing public-key file path (relative to %s),\n' "$CA_DIR"
    echo "or paste the entire public key on one line."
    ask 'Public key / path'
    input=$REPLY
    [[ -n $input ]] || return 0
    if [[ $input == "~/"* ]]; then input="$HOME/${input:2}"; fi
    if [[ -f $input ]]; then
        source=$input
        default_stem=${source##*/}
        default_stem=${default_stem%.pub}
    else
        printf '%s\n' "$input" > "$work/input.pub" || return 1
        source=$work/input.pub
        default_stem=""
    fi
    if ! validate_key "$source"; then
        error "Provide one valid raw OpenSSH public key (not a private key or certificate)."
        return 1
    fi

    ask 'Key filename (without .pub)' "$default_stem"
    stem=$REPLY
    valid_stem "$stem" || { error "Use a simple filename without spaces or directory separators."; return 1; }
    pub="$folder/$stem.pub"
    cert="$folder/$stem-cert.pub"
    [[ ! -e $cert ]] || { error "A certificate already exists. Use Renew instead."; return 1; }

    if [[ -e $pub && $(fingerprint "$pub") != "$(fingerprint "$work/validated.pub")" ]]; then
        error "A different public key already exists: $pub"; return 1
    fi
    cp -- "$work/validated.pub" "$work/request.pub" || return 1
    ask 'Key ID' "$stem-$(date +%Y)"
    key_id=$REPLY
    [[ -n $key_id && ! $key_id =~ [[:cntrl:]] ]] || { error "Invalid key ID"; return 1; }
    if [[ $1 == user ]]; then ask 'Principal(s), comma-separated (e.g. superadmin)'
    else ask 'Hostname principal(s), comma-separated' "$stem"; fi
    principals=$REPLY
    valid_principals "$principals" || { error "Explicit, comma-separated principals are required"; return 1; }
    ask 'Validity' '-5m:+26w'
    validity=$REPLY
    # Match your existing ssh-keygen command: OpenSSH default user extensions.
    options=()
    issue
}

select_cert() {
    local -a files=()
    local f i expected_type
    expected_type=${folder%_keys}
    shopt -s nullglob
    files=("$folder"/*-cert.pub)
    shopt -u nullglob
    (("${#files[@]}")) || { error "No certificates found in $folder/"; return 1; }
    printf '\nCertificates in %s/:\n' "$folder"
    for i in "${!files[@]}"; do
        f=${files[i]}
        inspect_certificate "$f" "$expected_type"
        printf '  %2d) [%-13s] %s  %s\n' "$((i+1))" "$inventory_state" "${f##*/}" "$expiry_display"
        [[ -z $inventory_note ]] || printf '      %s\n' "$inventory_note"
    done
    ask 'Select certificate (0 to cancel)'
    [[ $REPLY =~ ^[1-9][0-9]{0,5}$ ]] || return 1
    (( REPLY <= ${#files[@]} )) || { error "Invalid selection"; return 1; }
    cert=${files[REPLY-1]}
    stem=${cert##*/}
    stem=${stem%-cert.pub}
    pub="$folder/$stem.pub"
}

renew() {
    choose_type "$1" || return 1
    select_cert || return 1
    [[ -f $pub ]] || { error "Original public key is missing: $pub"; return 1; }
    valid_stem "$stem" || { error "Unsupported filename: $stem"; return 1; }
    validate_key "$pub" || { error "Invalid original public key: $pub"; return 1; }
    cp -- "$work/validated.pub" "$work/request.pub" || return 1

    local details actual_ca actual_type critical ext
    details=$(ssh-keygen -L -f "$cert") || return 1
    actual_ca=$(awk '$1=="Signing" && $2=="CA:" {print $4; exit}' <<< "$details")
    actual_type=$(awk '$1=="Type:" {print $3; exit}' <<< "$details")
    [[ $actual_ca == "$(fingerprint "$ca.pub")" && $actual_type == "$1" &&
       $(fingerprint "$cert") == "$(fingerprint "$pub")" ]] || {
        error "The existing certificate, CA and public key do not match."; return 1;
    }

    key_id=$(sed -n 's/^[[:space:]]*Key ID: "\(.*\)"$/\1/p' <<< "$details")
    principals=$(awk '
        /^[[:space:]]*Principals:/ {p=1; next}
        /^[[:space:]]*Critical Options:/ {p=0}
        p {sub(/^[[:space:]]+/, ""); printf "%s%s", sep, $0; sep=","}
    ' <<< "$details")
    [[ -n $key_id ]] && valid_principals "$principals" || {
        error "Cannot safely recover explicit principals and key ID"; return 1;
    }

    # Keep normal OpenSSH user permissions exactly as before; do not
    # silently drop custom critical options or unfamiliar extensions.
    critical=$(awk '/^[[:space:]]*Critical Options:/ {sub(/^[[:space:]]*Critical Options:[[:space:]]*/, ""); print; exit}' <<< "$details")
    [[ $critical == '(none)' ]] || { error "Custom critical options require manual renewal."; return 1; }
    options=()
    if [[ $1 == user ]]; then
        options=(-O clear)
        while IFS= read -r ext; do
            case "$ext" in
                ''|'(none)') ;;
                permit-X11-forwarding|permit-agent-forwarding|permit-port-forwarding|permit-pty|permit-user-rc|no-touch-required)
                    options+=(-O "$ext") ;;
                *) error "Custom extension '$ext' requires manual renewal."; return 1 ;;
            esac
        done < <(awk '/^[[:space:]]*Extensions:/ {p=1; sub(/^[[:space:]]*Extensions:[[:space:]]*/, ""); if(length) print; next} p {sub(/^[[:space:]]+/, ""); print}' <<< "$details")
    else
        ext=$(sed -n 's/^[[:space:]]*Extensions:[[:space:]]*//p' <<< "$details")
        [[ $ext == '(none)' ]] || { error "Custom host extensions require manual renewal."; return 1; }
    fi

    printf '\nExisting certificate:\n%s\n\n' "$details"
    ask 'New validity' '-5m:+26w'
    validity=$REPLY
    issue
}

# Re-sign an existing certificate with a new unique serial, preserving all
# other fields exactly. Used to resolve duplicate serial collisions from
# certificates issued manually before the tool managed serials.
reissue() {
    choose_type "$1" || return 1
    select_cert || return 1
    [[ -f $pub ]] || { error "Original public key is missing: $pub"; return 1; }
    valid_stem "$stem" || { error "Unsupported filename: $stem"; return 1; }
    validate_key "$pub" || { error "Invalid original public key: $pub"; return 1; }
    cp -- "$work/validated.pub" "$work/request.pub" || return 1

    local details actual_ca actual_type critical ext
    details=$(ssh-keygen -L -f "$cert") || return 1
    actual_ca=$(awk '$1=="Signing" && $2=="CA:" {print $4; exit}' <<< "$details")
    actual_type=$(awk '$1=="Type:" {print $3; exit}' <<< "$details")
    [[ $actual_ca == "$(fingerprint "$ca.pub")" && $actual_type == "$1" &&
       $(fingerprint "$cert") == "$(fingerprint "$pub")" ]] || {
        error "The existing certificate, CA and public key do not match."; return 1;
    }

    key_id=$(sed -n 's/^[[:space:]]*Key ID: "\(.*\)"$/\1/p' <<< "$details")
    principals=$(awk '
        /^[[:space:]]*Principals:/ {p=1; next}
        /^[[:space:]]*Critical Options:/ {p=0}
        p {sub(/^[[:space:]]+/, ""); printf "%s%s", sep, $0; sep=","}
    ' <<< "$details")
    [[ -n $key_id ]] && valid_principals "$principals" || {
        error "Cannot safely recover explicit principals and key ID"; return 1;
    }

    critical=$(awk '/^[[:space:]]*Critical Options:/ {sub(/^[[:space:]]*Critical Options:[[:space:]]*/, ""); print; exit}' <<< "$details")
    [[ $critical == '(none)' ]] || { error "Custom critical options require manual re-issue."; return 1; }
    options=()
    if [[ $1 == user ]]; then
        options=(-O clear)
        while IFS= read -r ext; do
            case "$ext" in
                ''|'(none)') ;;
                permit-X11-forwarding|permit-agent-forwarding|permit-port-forwarding|permit-pty|permit-user-rc|no-touch-required)
                    options+=(-O "$ext") ;;
                *) error "Custom extension '$ext' requires manual re-issue."; return 1 ;;
            esac
        done < <(awk '/^[[:space:]]*Extensions:/ {p=1; sub(/^[[:space:]]*Extensions:[[:space:]]*/, ""); if(length) print; next} p {sub(/^[[:space:]]+/, ""); print}' <<< "$details")
    else
        ext=$(sed -n 's/^[[:space:]]*Extensions:[[:space:]]*//p' <<< "$details")
        [[ $ext == '(none)' ]] || { error "Custom host extensions require manual re-issue."; return 1; }
    fi

    # Preserve the exact validity window from the existing certificate.
    local valid_line start_ts end_ts
    valid_line=$(sed -n 's/^[[:space:]]*Valid: *//p' <<< "$details")
    if [[ $valid_line =~ ^from\ ([^[:space:]]+)\ to\ ([^[:space:]]+)$ ]]; then
        start_ts=${BASH_REMATCH[1]}
        end_ts=${BASH_REMATCH[2]}
        validity="$(date -d "$start_ts" +%Y%m%d%H%M%S):$(date -d "$end_ts" +%Y%m%d%H%M%S)"
    elif [[ $valid_line == forever ]]; then
        validity='always:forever'
    else
        error "Cannot parse validity window from existing certificate; use Renew instead."
        return 1
    fi

    printf '\nExisting certificate:\n%s\n\n' "$details"
    printf 'A new certificate will be issued with a unique serial and the same validity window: %s\n' "$validity"
    printf 'The existing certificate will be archived. Distribute the new certificate to the user.\n'
    issue
}

# Read actual OpenSSH certificate validity dates (shown in UTC), not file mtimes.
expiry_status() {
    local validity_line=$1 now start="" end="" begin_epoch end_epoch delta
    now=$(date +%s)
    expiry_state=UNKNOWN
    expiry_display="Unknown validity"
    if [[ $validity_line =~ ^from\ ([^\ ]+)\ to\ ([^\ ]+)$ ]]; then
        start=${BASH_REMATCH[1]}
        end=${BASH_REMATCH[2]}
    elif [[ $validity_line == before\ * ]]; then
        end=${validity_line#before }
    elif [[ $validity_line == after\ * ]]; then
        start=${validity_line#after }
    elif [[ $validity_line != forever ]]; then
        return
    fi
    if [[ -n $start ]]; then
        begin_epoch=$(date -d "$start" +%s 2>/dev/null) || return
    fi
    if [[ -n $end ]]; then
        end_epoch=$(date -d "$end" +%s 2>/dev/null) || return
        delta=$((end_epoch - now))
        if (( delta <= 0 )); then
            expiry_state=EXPIRED
            expiry_display="Expired $end UTC ($(( (-delta) / 86400 ))d ago)"
            return
        fi
        expiry_display="Expires $end UTC ($(( (delta + 86399) / 86400 ))d remaining)"
    else
        expiry_display="No expiry"
    fi
    if [[ -n $start ]] && (( begin_epoch > now )); then
        expiry_state=NOT-YET-VALID
        expiry_display="Valid from $start UTC; $expiry_display"
    elif [[ -n $end ]] && (( delta <= WARN_DAYS * 86400 )); then
        expiry_state=EXPIRING
    else
        expiry_state=VALID
    fi
}

# Check the certificate's declared type/signing CA and its paired public key.
# This includes local KRL checking, not live authentication or remote trust.
inspect_certificate() {
    local f=$1 expected_type=$2 paired expected_ca actual_type actual_ca cert_fp pub_fp validity_line
    inventory_state=CHECK
    expiry_state=UNKNOWN
    expiry_display="Unknown validity"
    inventory_note=""
    inventory_details=$(ssh-keygen -L -f "$f" 2>/dev/null) || {
        inventory_note="Unreadable or invalid SSH certificate"; return
    }
    validity_line=$(sed -n 's/^[[:space:]]*Valid: *//p' <<< "$inventory_details")
    expiry_status "$validity_line"
    actual_type=$(awk '$1=="Type:" {print $3; exit}' <<< "$inventory_details")
    actual_ca=$(awk '$1=="Signing" && $2=="CA:" {print $4; exit}' <<< "$inventory_details")
    if [[ $actual_type != "$expected_type" ]]; then
        inventory_note="Wrong certificate type for this folder"; return
    fi
    expected_ca=$(fingerprint "${CA_NAME}_ssh_${expected_type}_ca.pub" 2>/dev/null) || {
        inventory_note="Cannot read expected CA public key"; return
    }
    if [[ -z $expected_ca || $actual_ca != "$expected_ca" ]]; then
        inventory_note="Signing CA fingerprint does not match"; return
    fi
    paired="${f%-cert.pub}.pub"
    if [[ ! -f $paired ]]; then
        inventory_note="Original public key missing: ${paired##*/}"; return
    fi
    if ! validate_key "$paired"; then
        inventory_note="Invalid original public key: ${paired##*/}"; return
    fi
    cert_fp=$(fingerprint "$f" 2>/dev/null) || cert_fp=""
    pub_fp=$(fingerprint "$paired" 2>/dev/null) || pub_fp=""
    if [[ -z $cert_fp || $cert_fp != "$pub_fp" ]]; then
        inventory_note="Certificate and public key fingerprints differ"; return
    fi
    local krc
    krl_query "$f"; krc=$?
    case $krc in
        1) inventory_state=REVOKED; inventory_note="Revoked by local KRL"; return ;;
        2) inventory_note="Cannot validate local KRL"; return ;;
    esac
    krl_query "$paired"; krc=$?
    case $krc in
        1) inventory_state=REVOKED; inventory_note="Underlying public key revoked by local KRL"; return ;;
        2) inventory_note="Cannot validate local KRL"; return ;;
    esac
    if [[ $expiry_state == UNKNOWN ]]; then
        inventory_note="Unrecognised certificate validity metadata"; return
    fi
    inventory_state=$expiry_state
}

inventory() {
    local mode=${1:-full} f kind dir serial_id signer_ca index
    local -A seen_serials=()
    local -A counts=([VALID]=0 [EXPIRING]=0 [EXPIRED]=0 [NOT-YET-VALID]=0 [UNSIGNED]=0 [CHECK]=0 [REVOKED]=0)
    local -a files=()
    printf '\nCertificate inventory (expiry warning: %s days, UTC)\n' "$WARN_DAYS"
    shopt -s nullglob
    for kind in user host; do
        dir="${kind}_keys"
        files=("$dir"/*-cert.pub)
        [[ $mode != full ]] || printf '\n%s/\n' "$dir"
        for f in "${files[@]}"; do
            inspect_certificate "$f" "$kind"
            (( counts[$inventory_state] += 1 ))
            # Legacy manually signed keys can reuse serials. Flag collisions
            # because KRL serial revocation applies to all such certificates.
            serial_id=$(awk '$1=="Serial:" {print $2; exit}' <<< "$inventory_details")
            signer_ca=$(awk '$1=="Signing" && $2=="CA:" {print $4; exit}' <<< "$inventory_details")
            if [[ $serial_id =~ ^[1-9][0-9]*$ && $signer_ca == SHA256:* ]]; then
                index="$signer_ca:$serial_id"
                if [[ -n ${seen_serials[$index]-} ]]; then
                    printf '  WARNING: Duplicate CA serial %s: %s and %s\n' "$serial_id" "${seen_serials[$index]}" "$f"
                else seen_serials[$index]=$f; fi
            fi
            if [[ $mode == full || $inventory_state != VALID ]]; then
                printf '  %-15s %s\n' "$inventory_state" "$f"
                printf '                  %s\n' "$expiry_display"
                [[ -z $inventory_note ]] || printf '                  %s\n' "$inventory_note"
                if [[ $mode == full && -n $inventory_details ]]; then
                    sed '1d' <<< "$inventory_details"
                fi
            fi
        done
        # Raw keys without a corresponding certificate are not expired:
        # they simply have no local certificate associated with them.
        for f in "$dir"/*.pub; do
            [[ $f == *-cert.pub || -e "${f%.pub}-cert.pub" ]] && continue
            if validate_key "$f"; then
                local krc
                krl_query "$f"; krc=$?
                case $krc in
                    0) inventory_state=UNSIGNED ;;
                    1) inventory_state=REVOKED ;;
                    *) inventory_state=CHECK ;;
                esac
                (( counts[$inventory_state] += 1 ))
                printf '  %-15s %s\n' "$inventory_state" "$f"
                [[ $mode != full ]] || printf '                  %s\n' "$(ssh-keygen -l -f "$f")"
            else
                (( counts[CHECK] += 1 ))
                printf '  %-15s %s (not a supported raw public key)\n' CHECK "$f"
            fi
        done
    done
    shopt -u nullglob
    printf '\nSummary: %d valid | %d expiring | %d expired | %d not yet valid | %d unsigned | %d revoked | %d check\n' \
        "${counts[VALID]}" "${counts[EXPIRING]}" "${counts[EXPIRED]}" \
        "${counts[NOT-YET-VALID]}" "${counts[UNSIGNED]}" "${counts[REVOKED]}" "${counts[CHECK]}"
}

# Also allow a non-interactive inventory without entering the menu.
case "${1-}" in
    --inventory) inventory full; exit 0 ;;
    --attention) inventory attention; exit 0 ;;
    --ca-health) ca_health quick; exit $? ;;
    --verify-ca) ca_health interactive; exit $? ;;
    --export-trust) export_trust; exit $? ;;
    "") ;;
    *) echo "Usage: $0 [--inventory|--attention|--ca-health|--verify-ca|--export-trust]" >&2; exit 2 ;;
esac

# Immediately show items requiring attention; rescan on demand via option 5.
inventory attention
while true; do
    printf '\n%s SSH CA\n' "$CA_NAME"
    printf '  1) Sign new user key\n  2) Sign new host key\n  3) Renew user certificate\n  4) Renew host certificate\n  5) Certificate inventory\n  6) CA health / key-pair verification\n  7) Prepare a CA rotation\n  8) Revocation management (KRL)\n  9) Export public trust material\n 10) Verify a detached CA signature\n 11) Re-issue user cert with new serial (fix duplicate)\n 12) Re-issue host cert with new serial (fix duplicate)\n  0) Exit\n'
    ask 'Choice'
    case "$REPLY" in
        1) sign_new user || : ;;
        2) sign_new host || : ;;
        3) renew user || : ;;
        4) renew host || : ;;
        5) inventory full ;;
        6) ca_health interactive || : ;;
        7) prepare_rotation || : ;;
        8) manage_revocation || : ;;
        9) export_trust || : ;;
        10) verify_detached || : ;;
        11) reissue user || : ;;
        12) reissue host || : ;;
        0) exit 0 ;;
        *) echo 'Invalid choice.' ;;
    esac
done

esac


