#!/usr/bin/env bash
set -euo pipefail

# This script refreshes the local AI-facing xp2p command map from the upstream GitHub repository.

OUT_FILE="docs/ai/xp2p-commands-map.md"
TMP_FILE="$(mktemp)"
BASE_URL="https://raw.githubusercontent.com/NlightN22/xray-p2p/main/commands_map"

FILES=(
  "xp2p.md"
  "xp2p_client.md"
  "xp2p_server.md"
  "xp2p_diag.md"
  "xp2p_ping.md"
)

cleanup() {
  rm -f "$TMP_FILE"
}

trap cleanup EXIT

mkdir -p "$(dirname "$OUT_FILE")"

{
  echo "# xray-p2p command map"
  echo
  echo "Generated from:"
  echo
  echo "- https://github.com/NlightN22/xray-p2p/tree/main/commands_map"
  echo
  echo "Generated at:"
  echo
  echo '```text'
  date -Iseconds
  echo '```'
  echo

  for file in "${FILES[@]}"; do
    url="${BASE_URL}/${file}"

    echo
    echo "---"
    echo
    echo "## ${file}"
    echo
    echo "Source: ${url}"
    echo

    echo "Fetching ${url}..." >&2

    curl \
      --fail \
      --silent \
      --show-error \
      --location \
      --connect-timeout 10 \
      --max-time 30 \
      --retry 2 \
      --retry-delay 2 \
      "$url"

    echo
  done
} > "$TMP_FILE"

mv "$TMP_FILE" "$OUT_FILE"

echo "Updated: $OUT_FILE"