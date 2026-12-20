"""SSH command construction and remote authorized_keys operations."""

from __future__ import annotations

import shlex
import subprocess
from pathlib import Path


LEGACY_KEX_ALGORITHMS = (
    "diffie-hellman-group-exchange-sha1,"
    "diffie-hellman-group14-sha1,"
    "diffie-hellman-group1-sha1"
)


def ssh_options(private_key: Path | None, port: int, *, key_only: bool, legacy_kex: bool) -> list[str]:
    options = [
        "-o",
        "PubkeyAcceptedAlgorithms=+ssh-rsa",
        "-o",
        "HostkeyAlgorithms=+ssh-rsa",
        "-o",
        f"Port={port}",
        "-o",
        "StrictHostKeyChecking=accept-new",
    ]
    if private_key is not None:
        options[0:0] = ["-i", str(private_key), "-o", "IdentitiesOnly=yes"]
    if legacy_kex:
        options.extend(["-o", f"KexAlgorithms=+{LEGACY_KEX_ALGORITHMS}"])
    if key_only:
        options[0:0] = [
            "-F",
            "/dev/null",
        ]
        options.extend(
            [
                "-o",
                "PreferredAuthentications=publickey",
                "-o",
                "PasswordAuthentication=no",
                "-o",
                "BatchMode=yes",
            ]
        )
    return options


def run_ssh(
    address: str,
    port: int,
    user: str,
    private_key: Path | None,
    script: str,
    *,
    key_only: bool = False,
) -> subprocess.CompletedProcess[str]:
    command = [
        "ssh",
        *ssh_options(private_key, port, key_only=key_only, legacy_kex=False),
        f"{user}@{address}",
        script,
    ]
    result = subprocess.run(command, text=True)
    if result.returncode != 255:
        return result

    fallback_command = [
        "ssh",
        *ssh_options(private_key, port, key_only=key_only, legacy_kex=True),
        f"{user}@{address}",
        script,
    ]
    return subprocess.run(fallback_command, text=True)


def install_script(public_key: str, platform: str, authorized_keys_path: str, debug: bool) -> str:
    return f"""set -eu
platform={shlex.quote(platform)}
authorized_keys_path={shlex.quote(authorized_keys_path)}
public_key={shlex.quote(public_key)}
debug={shlex.quote(str(debug).lower())}

if [ "$platform" = auto ]; then
  if [ -f /etc/openwrt_release ]; then
    platform=openwrt
  elif [ -f /etc/platform ] && grep -qi pfsense /etc/platform 2>/dev/null; then
    platform=pfsense
  elif [ -f /etc/version ] && grep -qi pfsense /etc/version 2>/dev/null; then
    platform=pfsense
  elif command -v uname >/dev/null 2>&1 && [ "$(uname -s 2>/dev/null || true)" = FreeBSD ]; then
    platform=freebsd
  else
    platform=linux
  fi
  echo "Detected platform: $platform"
fi

install_key() {{
  path="$1"
  mkdir -p "$(dirname "$path")"
  if [ -L "$path" ]; then
    echo "Replacing authorized_keys symlink with a regular file: $path"
    tmp="${{path}}.ansible-authorized-keys.$$"
    cat "$path" > "$tmp" 2>/dev/null || : > "$tmp"
    rm -f "$path"
    cat "$tmp" > "$path"
    rm -f "$tmp"
  fi
  if [ -e "$path" ] && [ ! -f "$path" ]; then
    echo "$path exists but is not a regular file" >&2
    return 1
  fi
  if [ ! -e "$path" ]; then
    : > "$path"
  fi
  owner="$(id -u 2>/dev/null || echo 0)"
  group="$(id -g 2>/dev/null || echo 0)"
  chown "$owner:$group" "$(dirname "$path")" "$path" 2>/dev/null || true
  chmod 700 "$(dirname "$path")" 2>/dev/null || true
  chmod 600 "$path"
  if ! grep -qxF -- "$public_key" "$path"; then
    if [ -s "$path" ] && [ -n "$(tail -c 1 "$path")" ]; then
      printf '\\n' >> "$path"
    fi
    printf '%s\\n' "$public_key" >> "$path"
  fi
}}

if [ -n "$authorized_keys_path" ]; then
  install_key "$authorized_keys_path"
else
  mkdir -p "$HOME/.ssh"
  owner="$(id -u 2>/dev/null || echo 0)"
  group="$(id -g 2>/dev/null || echo 0)"
  chown "$owner:$group" "$HOME/.ssh" 2>/dev/null || true
  chmod go-w "$HOME" 2>/dev/null || true
  chmod 700 "$HOME/.ssh"
  install_key "$HOME/.ssh/authorized_keys"
  command -v restorecon >/dev/null 2>&1 && restorecon -R "$HOME/.ssh" 2>/dev/null || true
  if [ "$platform" = openwrt ]; then
    mkdir -p /etc/dropbear
    owner="$(id -u 2>/dev/null || echo 0)"
    group="$(id -g 2>/dev/null || echo 0)"
    chown "$owner:$group" /etc/dropbear 2>/dev/null || true
    chmod 700 /etc/dropbear
    install_key /etc/dropbear/authorized_keys
  fi
fi

if [ "$debug" = true ]; then
  echo '--- remote debug: account ---'
  id
  printf 'HOME=%s\\n' "$HOME"
  echo '--- remote debug: key presence ---'
  key_paths="$HOME/.ssh/authorized_keys"
  if [ -n "$authorized_keys_path" ]; then
    key_paths="$authorized_keys_path"
  elif [ "$platform" = openwrt ]; then
    key_paths="/etc/dropbear/authorized_keys $key_paths"
  fi
  for path in $key_paths; do
    [ -f "$path" ] || continue
    grep -qxF -- "$public_key" "$path" && echo "present $path" || echo "absent $path"
    echo "line_count $path $(wc -l < "$path")"
  done
fi
"""


def diagnose_script(public_key: str, platform: str, authorized_keys_path: str) -> str:
    return f"""set +e
platform={shlex.quote(platform)}
authorized_keys_path={shlex.quote(authorized_keys_path)}
public_key={shlex.quote(public_key)}

if [ "$platform" = auto ]; then
  if [ -f /etc/openwrt_release ]; then
    platform=openwrt
  elif [ -f /etc/platform ] && grep -qi pfsense /etc/platform 2>/dev/null; then
    platform=pfsense
  elif [ -f /etc/version ] && grep -qi pfsense /etc/version 2>/dev/null; then
    platform=pfsense
  elif command -v uname >/dev/null 2>&1 && [ "$(uname -s 2>/dev/null || true)" = FreeBSD ]; then
    platform=freebsd
  else
    platform=linux
  fi
fi

echo '--- remote diagnostic: account ---'
id 2>/dev/null || true
printf 'HOME=%s\\n' "$HOME"
printf 'platform=%s\\n' "$platform"

echo '--- remote diagnostic: sshd effective auth settings ---'
if command -v sshd >/dev/null 2>&1; then
  sshd -T 2>/dev/null | grep -Ei '^(pubkeyauthentication|authorizedkeysfile|permitrootlogin|strictmodes|passwordauthentication) ' || true
else
  echo 'sshd command not found'
fi

echo '--- remote diagnostic: authorized_keys files ---'
key_paths="$HOME/.ssh/authorized_keys"
if [ -n "$authorized_keys_path" ]; then
  key_paths="$authorized_keys_path"
elif [ "$platform" = openwrt ]; then
  key_paths="/etc/dropbear/authorized_keys $key_paths"
fi
for path in $key_paths; do
  dir="$(dirname "$path")"
  echo "path $path"
  [ -L "$path" ] && printf 'symlink_target %s\\n' "$(readlink "$path" 2>/dev/null || true)"
  ls -ld "$HOME" "$dir" 2>/dev/null || true
  ls -l "$path" 2>/dev/null || echo "missing $path"
  stat -c '%U:%G %a %n' "$dir" "$path" 2>/dev/null || stat -f '%Su:%Sg %Lp %N' "$dir" "$path" 2>/dev/null || true
  command -v lsattr >/dev/null 2>&1 && lsattr -d "$dir" "$path" 2>/dev/null || true
  if [ -f "$path" ]; then
    grep -qxF -- "$public_key" "$path" && echo "key_present yes" || echo "key_present no"
    echo "line_count $(wc -l < "$path" 2>/dev/null || echo unknown)"
  fi
done
"""


def verify_script() -> str:
    return """echo key_auth_ok
if command -v hostname >/dev/null 2>&1; then
  hostname
elif command -v uname >/dev/null 2>&1; then
  uname -n
fi
"""


def remove_script(remove_key: str, platform: str, authorized_keys_path: str) -> str:
    return f"""set -eu
platform={shlex.quote(platform)}
authorized_keys_path={shlex.quote(authorized_keys_path)}
remove_key={shlex.quote(remove_key)}

if [ "$platform" = auto ]; then
  if [ -f /etc/openwrt_release ]; then
    platform=openwrt
  elif [ -f /etc/platform ] && grep -qi pfsense /etc/platform 2>/dev/null; then
    platform=pfsense
  elif [ -f /etc/version ] && grep -qi pfsense /etc/version 2>/dev/null; then
    platform=pfsense
  elif command -v uname >/dev/null 2>&1 && [ "$(uname -s 2>/dev/null || true)" = FreeBSD ]; then
    platform=freebsd
  else
    platform=linux
  fi
fi

remove_key_from_file() {{
  path="$1"
  [ -f "$path" ] || return 0
  tmp="${{path}}.ansible-rsa-migration.$$"
  grep -vxF -- "$remove_key" "$path" > "$tmp" || true
  cat "$tmp" > "$path"
  rm -f "$tmp"
  chmod 600 "$path"
  if grep -qxF -- "$remove_key" "$path"; then
    echo "legacy key still present in $path" >&2
    return 1
  fi
}}

if [ -n "$authorized_keys_path" ]; then
  remove_key_from_file "$authorized_keys_path"
else
  remove_key_from_file "$HOME/.ssh/authorized_keys"
  if [ "$platform" = openwrt ]; then
    remove_key_from_file /etc/dropbear/authorized_keys
  fi
fi
"""
