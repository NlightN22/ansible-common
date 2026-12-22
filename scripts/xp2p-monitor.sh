#!/bin/sh

ANSIBLE_HOST_PATTERN="${ANSIBLE_HOST_PATTERN:-openwrt}"

# Process search pattern
PROC_PATTERN="${PROC_PATTERN:-/etc/xp2p/bin/xray}"

# Main remote endpoint, supplied by the caller
WATCH_ENDPOINT_1="${WATCH_ENDPOINT_1:-192.0.2.1:443}"

# Second remote endpoint, supplied by the caller
WATCH_ENDPOINT_2="${WATCH_ENDPOINT_2:-198.51.100.1:443}"

# Local network regex for suspicious local/reverse traffic
LOCAL_REGEX="${LOCAL_REGEX:-a^}"

# Optional extra regex for suspicious ports or networks
EXTRA_REGEX="${EXTRA_REGEX:-10051|:445|:8080|:8007|:7680|:62022}"

# Number of iterations
COUNT="${COUNT:-30}"

# Delay between iterations
SLEEP="${SLEEP:-3}"

# Number of top rows to show
TOP="${TOP:-15}"

usage() {
  cat <<EOF
Usage:
  $0 [--once]
  $0 [--loop]
  $0 --all-routers [--hosts <ansible-pattern>]

Options:
  --once              Collect one local snapshot and exit.
  --loop              Collect local snapshots in a loop. This is the default.
  --all-routers       Collect one snapshot from all selected OpenWrt routers.
  --hosts PATTERN     Override Ansible host pattern for --all-routers.
  --count COUNT       Override local loop iteration count.
  --sleep SECONDS     Override delay between local loop iterations.
  --top COUNT         Override number of top rows.
  -h, --help          Show this help.
EOF
}

run_all_routers() {
  if ! command -v ansible >/dev/null 2>&1; then
    echo "ansible command not found" >&2
    exit 1
  fi

  ansible "$ANSIBLE_HOST_PATTERN" \
    -m ansible.builtin.script \
    -a "$0 --once --top $TOP"
}

find_pid() {
  pgrep -f "$PROC_PATTERN" | head -1
}

tcp_list() {
  PID="$1"

  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -p "$PID" -a -iTCP 2>/dev/null
    return
  fi

  if command -v ss >/dev/null 2>&1; then
    ss -antp 2>/dev/null
    return
  fi

  netstat -ant 2>/dev/null
}

count_state() {
  PID="$1"
  STATE="$2"

  tcp_list "$PID" | grep -c "$STATE"
}

count_pattern() {
  PID="$1"
  PATTERN="$2"

  tcp_list "$PID" | grep -Ec "$PATTERN"
}

show_top_established() {
  PID="$1"

  tcp_list "$PID" \
    | grep 'ESTABLISHED\|ESTAB' \
    | awk '
        /->/ {
          line = $0
          sub(/^.*->/, "", line)
          sub(/[[:space:]].*$/, "", line)
          print line
          next
        }
        $1 ~ /^tcp/ && $6 ~ /ESTABLISHED|ESTAB/ {
          print $5
          next
        }
        $1 ~ /ESTABLISHED|ESTAB/ {
          print $5
          next
        }
      ' \
    | grep -v '^$' \
    | sort \
    | uniq -c \
    | sort -nr \
    | head -"$TOP"
}

show_top_suspicious() {
  PID="$1"

  tcp_list "$PID" \
    | grep -E "$LOCAL_REGEX|$EXTRA_REGEX" \
    | awk '{print $0}' \
    | head -"$TOP"
}

show_limits() {
  PID="$1"

  if [ -r "/proc/$PID/limits" ]; then
    grep -i "open files" "/proc/$PID/limits"
  fi
}

show_fd_count() {
  PID="$1"

  ls "/proc/$PID/fd" 2>/dev/null | wc -l
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --once)
      COUNT=1
      SLEEP=0
      shift
      ;;
    --loop)
      shift
      ;;
    --all-routers)
      RUN_ALL_ROUTERS=true
      shift
      ;;
    --hosts)
      if [ "$#" -lt 2 ]; then
        echo "--hosts requires an Ansible host pattern" >&2
        exit 1
      fi
      ANSIBLE_HOST_PATTERN="$2"
      shift 2
      ;;
    --count)
      if [ "$#" -lt 2 ]; then
        echo "--count requires a value" >&2
        exit 1
      fi
      COUNT="$2"
      shift 2
      ;;
    --sleep)
      if [ "$#" -lt 2 ]; then
        echo "--sleep requires a value" >&2
        exit 1
      fi
      SLEEP="$2"
      shift 2
      ;;
    --top)
      if [ "$#" -lt 2 ]; then
        echo "--top requires a value" >&2
        exit 1
      fi
      TOP="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ "${RUN_ALL_ROUTERS:-false}" = true ]; then
  run_all_routers
  exit 0
fi

echo "===== xp2p/xray monitor ====="
echo "HOSTNAME=$(cat /proc/sys/kernel/hostname 2>/dev/null || hostname 2>/dev/null || echo unknown)"
echo "PROC_PATTERN=$PROC_PATTERN"
echo "WATCH_ENDPOINT_1=$WATCH_ENDPOINT_1"
echo "WATCH_ENDPOINT_2=$WATCH_ENDPOINT_2"
echo "LOCAL_REGEX=$LOCAL_REGEX"
echo "EXTRA_REGEX=$EXTRA_REGEX"
echo "COUNT=$COUNT"
echo "SLEEP=$SLEEP"
echo

i=1

while [ "$i" -le "$COUNT" ]; do
  PID="$(find_pid)"

  date

  if [ -z "$PID" ]; then
    echo "PID=not_found"
    echo "----"
    sleep "$SLEEP"
    i=$((i + 1))
    continue
  fi

  echo "PID=$PID"
  echo "FD=$(show_fd_count "$PID")"
  echo "LIMIT=$(show_limits "$PID" | awk '{print $(NF-2) "/" $(NF-1), $NF}')"

  echo "CLOSE_WAIT=$(count_state "$PID" CLOSE_WAIT)"
  echo "SYN_SENT=$(count_state "$PID" SYN_SENT)"
  echo "ESTABLISHED=$(count_state "$PID" ESTABLISHED)"
  echo "TIME_WAIT=$(count_state "$PID" TIME_WAIT)"

  echo "TO_ENDPOINT_1=$(count_pattern "$PID" "$WATCH_ENDPOINT_1")"
  echo "TO_ENDPOINT_2=$(count_pattern "$PID" "$WATCH_ENDPOINT_2")"
  echo "LOCAL_MATCH=$(count_pattern "$PID" "$LOCAL_REGEX")"
  echo "EXTRA_MATCH=$(count_pattern "$PID" "$EXTRA_REGEX")"

  echo
  echo "Top ESTABLISHED destinations:"
  show_top_established "$PID"

  echo
  echo "Suspicious sample:"
  show_top_suspicious "$PID"

  echo "----"

  sleep "$SLEEP"
  i=$((i + 1))
done
