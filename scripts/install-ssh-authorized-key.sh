#!/bin/sh
# Inventory controller when checked out; standalone bootstrap when piped to sh.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd) || script_dir=.
bootstrap=false
previous=
for argument do
    [ "$argument" != --bootstrap ] || bootstrap=true
    if [ "$previous" = --key ] || [ "$previous" = -k ]; then
        case "$argument" in ssh-*\ *|ecdsa-*\ *|sk-*\ *) bootstrap=true ;; esac
    fi
    previous=$argument
done
if [ "$bootstrap" = false ] && [ "${0##*/}" = install-ssh-authorized-key.sh ] \
    && [ -f "$script_dir/ssh_authorized_key/cli.py" ]; then
    exec python3 "$script_dir/ssh_authorized_key/cli.py" "$@"
fi

fail() { printf '%s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'EOF'
Usage: sh -s -- --key 'PUBLIC_KEY' [--platform auto|linux|openwrt]
       [--authorized-keys-path PATH] [--dry-run]

Run as root on the target host. Existing keys are preserved.
Linux defaults to /root/.ssh/authorized_keys; OpenWrt to /etc/dropbear/authorized_keys.
From a checkout, use --bootstrap to select this mode explicitly.
EOF
}

public_key= platform=auto authorized_keys_path= dry_run=false
while [ "$#" -gt 0 ]; do
    case "$1" in
        --bootstrap) shift ;;
        --key|-k|--platform|--authorized-keys-path)
            [ "$#" -ge 2 ] || fail "Missing value for $1"
            case "$1" in
                --key|-k) public_key=$2 ;;
                --platform) platform=$2 ;;
                --authorized-keys-path) authorized_keys_path=$2 ;;
            esac
            shift 2 ;;
        --dry-run) dry_run=true; shift ;;
        --help|-h) usage; exit 0 ;;
        *) fail "Unknown bootstrap option: $1" ;;
    esac
done
[ -n "$public_key" ] || fail "Provide --key with one complete public key"
case "$public_key" in *'
'*|*"$(printf '\r')"*) fail "The public key must be a single line" ;; esac
key_type=$(printf '%s\n' "$public_key" | awk '{print $1}')
key_blob=$(printf '%s\n' "$public_key" | awk '{print $2}')
case "$key_type" in
    ssh-rsa|ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com) ;;
    *) fail "Unsupported public key type: $key_type" ;;
esac
case "$key_blob" in ''|*[!A-Za-z0-9+/=]*) fail "Invalid public key encoding" ;; esac
case "$platform" in
    auto) if [ -f /etc/openwrt_release ]; then platform=openwrt; else platform=linux; fi ;;
    linux|openwrt) ;;
    *) fail "Unsupported bootstrap platform: $platform" ;;
esac
if [ -z "$authorized_keys_path" ]; then
    case "$platform" in
        linux) authorized_keys_path=/root/.ssh/authorized_keys ;;
        openwrt) authorized_keys_path=/etc/dropbear/authorized_keys ;;
    esac
fi
if [ "$dry_run" = true ]; then
    printf 'Would install public key in %s (directory 700, file 600)\n' "$authorized_keys_path"
    exit 0
fi
[ "$(id -u)" = 0 ] || fail "Run bootstrap as root"
key_dir=$(dirname -- "$authorized_keys_path")
[ ! -L "$key_dir" ] || fail "Refusing a symlink key directory: $key_dir"
[ ! -L "$authorized_keys_path" ] || fail "Refusing a symlink authorized_keys file"
if [ -e "$authorized_keys_path" ] && [ ! -f "$authorized_keys_path" ]; then
    fail "authorized_keys is not a regular file"
fi
umask 077
mkdir -p "$key_dir"
chown 0:0 "$key_dir"
chmod 700 "$key_dir"
lock_dir="$key_dir/.authorized-key-install.lock"
attempt=0
until mkdir "$lock_dir" 2>/dev/null; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 5 ] || fail "Another authorized-key installation holds $lock_dir"
    sleep 1
done
trap 'rmdir "$lock_dir"' 0
trap 'exit 1' 1 2 15
[ -e "$authorized_keys_path" ] || : > "$authorized_keys_path"
chown 0:0 "$authorized_keys_path"
chmod 600 "$authorized_keys_path"

# Compare key material so comment changes do not create duplicates or remove
# restrictions attached to a key that is already present.
if awk -v type="$key_type" -v blob="$key_blob" '
    /^[[:space:]]*#/ { next }
    { for (i = 1; i < NF; i++) {
        if ($i ~ /^(ssh-|ecdsa-|sk-)/) {
            if ($i == type && $(i + 1) == blob) found = 1
            break
        }
    } }
    END { exit !found }
' "$authorized_keys_path"; then
    printf 'Key already present: %s\n' "$authorized_keys_path"
else
    # Separate a final line without a newline before appending the new key.
    if [ -s "$authorized_keys_path" ] && [ -n "$(tail -c 1 "$authorized_keys_path")" ]; then
        printf '\n' >> "$authorized_keys_path"
    fi
    printf '%s\n' "$public_key" >> "$authorized_keys_path"
    printf 'Key installed: %s\n' "$authorized_keys_path"
fi
if command -v restorecon >/dev/null 2>&1; then
    restorecon "$key_dir" "$authorized_keys_path" || true
fi
