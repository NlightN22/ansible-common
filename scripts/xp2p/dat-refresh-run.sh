#!/usr/bin/env bash
set -euo pipefail

project_dir="${INFRA_PROJECT_DIR:?Set INFRA_PROJECT_DIR to the consuming project}"
star_id="${XP2P_DAT_REFRESH_STAR_ID:?Select the DAT model}"
openwrt_hosts="${XP2P_DAT_REFRESH_OPENWRT_HOSTS:-}"

if [ ! -d "$project_dir" ]; then
  echo "LUKS storage is not mounted or project is unavailable: $project_dir" >&2
  exit 1
fi

cd "$project_dir"
export NO_PROXY='*' no_proxy='*'
export ANSIBLE_LOCAL_TEMP=/tmp/ansible-local
export ANSIBLE_REMOTE_TEMP=/tmp/ansible-remote
export ANSIBLE_SSH_CONTROL_PATH_DIR=/tmp/ansible-cp
args=(
  playbooks/xp2p/dat_refresh.yml
  -e "three_x_ui_star_id=${star_id}"
  -e xp2p_dat_refresh_restart_service=true
)

if [ -n "$openwrt_hosts" ]; then
  args+=(-e "xp2p_dat_refresh_openwrt_hosts=${openwrt_hosts}")
fi

exec 9>"${OPENWRT_MAINTENANCE_LOCK:-/run/lock/openwrt-maintenance.lock}"
if ! flock -w 1800 9; then
  echo "Timed out waiting for OpenWrt maintenance lock" >&2
  exit 75
fi
exec /usr/bin/ansible-playbook "${args[@]}"
