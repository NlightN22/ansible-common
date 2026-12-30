#!/usr/bin/env bash
# Open a LUKS container (prompts for the passphrase), mount it and optionally
# start systemd units that depend on it. Idempotent: every step is skipped
# when it is already done.
#
# Usage:
#   unlock-luks-volume.sh --container /path/file.luks --name mapper_name \
#     --mountpoint /mnt/point [--start unit.service]...
set -euo pipefail

container="" name="" mountpoint_path="" units=()

usage() {
  sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
  exit "${1:-0}"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --container) container="$2"; shift 2 ;;
    --name) name="$2"; shift 2 ;;
    --mountpoint) mountpoint_path="$2"; shift 2 ;;
    --start) units+=("$2"); shift 2 ;;
    -h|--help) usage 0 ;;
    *) echo "unknown argument: $1" >&2; usage 2 ;;
  esac
done

[ -n "$container" ] && [ -n "$name" ] && [ -n "$mountpoint_path" ] || usage 2
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }

if cryptsetup status "$name" >/dev/null 2>&1; then
  echo "LUKS mapping $name is already open"
else
  cryptsetup open "$container" "$name"
fi

mkdir -p "$mountpoint_path"
if mountpoint -q "$mountpoint_path"; then
  echo "$mountpoint_path is already mounted"
else
  mount "/dev/mapper/$name" "$mountpoint_path"
  echo "mounted /dev/mapper/$name at $mountpoint_path"
fi

for unit in "${units[@]}"; do
  systemctl reset-failed "$unit" 2>/dev/null || true
  systemctl start "$unit"
  echo "$unit: $(systemctl is-active "$unit")"
done
