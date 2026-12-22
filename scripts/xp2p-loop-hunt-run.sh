#!/usr/bin/env bash
set -euo pipefail
umask 077
project_dir="${INFRA_PROJECT_DIR:?Set INFRA_PROJECT_DIR to the consuming project}"
cd "$project_dir"
out_dir="${OUT_DIR:-$project_dir/logs/xp2p-loop-hunt}"
count="${COUNT:-6}"
interval="${INTERVAL:-10}"
mkdir -p "$out_dir"
hosts="$(mktemp)"
trap 'rm -f "$hosts"' EXIT
python3 - "${XP2P_LOOP_TARGET_GROUP:?Select an inventory scope}" "${XP2P_LOOP_INVENTORY:-inventory/prod}" > "$hosts" <<'PY'
import json
import subprocess
import sys

scope, inventory = sys.argv[1:]
result = subprocess.run(['ansible', '-i', inventory, scope, '--list-hosts'],
                        capture_output=True, text=True, check=True)
for host in result.stdout.splitlines()[1:]:
    host = host.strip()
    if not host:
        continue
    result = subprocess.run(['ansible-inventory', '-i', inventory, '--host', host],
                            capture_output=True, text=True, check=True)
    value = json.loads(result.stdout)
    # The caller owns address resolution. Never silently choose a public fallback.
    address = value.get('ansible_host')
    if not address:
        raise RuntimeError('Declare a resolved management address for ' + host)
    print(host + '=' + address)
PY
if [ -n "${HOSTS_FILE:-}" ]; then cat "$HOSTS_FILE" >> "$hosts"; fi
report="$out_dir/xp2p_loop_hunt_$(date -u +%Y%m%dT%H%M%SZ).md"
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
{
  echo '# XP2P Loop Hunt Report'
  echo
  echo "Generated at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo '```text'
  "$script_dir/xp2p-loop-hunt.py" --key "${XP2P_LOOP_SSH_KEY:?Supply the SSH key}" \
    --hosts-file "$hosts" --count "$count" --interval "$interval" \
    --local-regex "${LOCAL_REGEX:-a^}"
  echo '```'
} | tee "$report"
