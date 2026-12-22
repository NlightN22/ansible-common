#!/usr/bin/env bash
set -euo pipefail
umask 077
project_dir="${INFRA_PROJECT_DIR:?Set INFRA_PROJECT_DIR to the consuming project}"
cd "$project_dir"
export NO_PROXY='*' no_proxy='*'
export ANSIBLE_LOCAL_TEMP=/tmp/ansible-local
export ANSIBLE_REMOTE_TEMP=/tmp/ansible-remote
export ANSIBLE_SSH_CONTROL_PATH_DIR=/tmp/ansible-cp
exec 9>"${OPENWRT_MAINTENANCE_LOCK:-/run/lock/openwrt-maintenance.lock}"
if ! flock -w 1800 9; then
  echo "Timed out waiting for OpenWrt maintenance lock" >&2
  exit 75
fi
exec /usr/bin/ansible-playbook -i inventory/prod playbooks/openwrt/reconcile.yml \
  -e "target_group=${OPENWRT_RECONCILE_TARGET_GROUP:?Select the reconciliation scope}" \
  -e openwrt_reconcile_confirm=true
