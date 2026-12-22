#!/usr/bin/env bash
set -u
set -o pipefail

ROOT_DIR="${INFRA_PROJECT_DIR:?Set INFRA_PROJECT_DIR to the consuming project}"
BACKUP_ROOT="${OPENWRT_CONFIG_BACKUP_ROOT:-/var/backups/openwrt}"
LOG_DIR="${BACKUP_ROOT}/logs"
RUN_ID="$(date +%Y%m%d-%H%M%S)"
LOG_FILE="${LOG_DIR}/ansible-openwrt-config-backup-${RUN_ID}.log"

usage() {
  cat <<'USAGE'
Usage: scripts/openwrt/config-backup.sh [ansible-playbook arguments...]

Collect OpenWrt sysupgrade configuration backups through Ansible.
The script writes logs under /var/backups/openwrt/logs by default.

Environment:
  OPENWRT_CONFIG_BACKUP_ROOT   Local backup root, default /var/backups/openwrt.
  APPRISE_URL                  Optional Apprise URL for failure notification.
USAGE
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
esac

if [ -n "${OPENWRT_BACKUP_REQUIRED_MOUNT:-}" ] && ! mountpoint -q "$OPENWRT_BACKUP_REQUIRED_MOUNT"; then
  echo "Required backup storage is not mounted: $OPENWRT_BACKUP_REQUIRED_MOUNT" >&2
  exit 1
fi

mkdir -p "${LOG_DIR}"
cd "${ROOT_DIR}" || exit 1

notify_failure() {
  local rc="$1"

  [ -n "${APPRISE_URL:-}" ] || return 0
  command -v apprise >/dev/null 2>&1 || return 0

  apprise -vv \
    -t "FAILED OpenWrt config backup" \
    -b "OpenWrt config backup failed on $(hostname -f 2>/dev/null || hostname). Exit code: ${rc}. Log: ${LOG_FILE}" \
    "${APPRISE_URL}" >/dev/null 2>&1 || true
}

ANSIBLE_FORCE_COLOR=false ansible-playbook playbooks/openwrt/config_backup.yml "$@" >"${LOG_FILE}" 2>&1
rc="$?"

if [ "${rc}" -ne 0 ]; then
  notify_failure "${rc}"
  echo "OpenWrt config backup failed. Log: ${LOG_FILE}" >&2
  exit "${rc}"
fi

echo "OpenWrt config backup completed. Log: ${LOG_FILE}"
