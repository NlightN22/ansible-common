#!/usr/bin/env bash
# Make Git checkouts writable by every member of an operator group.
# Usage: setup-shared-checkout.sh <group> <repo> [<repo>...]   (run as root)
# Idempotent. Files without group read access (private files) are left as is.
set -euo pipefail

[ "$#" -ge 2 ] || { echo "usage: $0 <group> <repo>..." >&2; exit 2; }
group=$1
shift
getent group "$group" >/dev/null || { echo "no such group: $group" >&2; exit 2; }
command -v setfacl >/dev/null || { echo "setfacl not found: install the acl package" >&2; exit 2; }

for repo in "$@"; do
  repo=$(realpath "$repo")
  [ -d "$repo/.git" ] || { echo "not a git checkout: $repo" >&2; exit 2; }
  find "$repo" -xdev \( -type f -o -type d \) -exec chgrp "$group" {} +
  find "$repo" -xdev -type d -perm -g+r -exec chmod g+ws {} +
  find "$repo" -xdev -path "$repo/.git/objects" -prune -o -type f -perm -g+r -exec chmod g+w {} +
  # Default ACLs keep new files group-writable regardless of the creator's umask.
  find "$repo" -xdev -type d -perm -g+w -exec setfacl -m "d:g:$group:rwX" {} +
  git -c safe.directory="$repo" -C "$repo" config core.sharedRepository group
  git config --system --get-all safe.directory | grep -qxF "$repo" ||
    git config --system --add safe.directory "$repo"
  echo "shared with $group: $repo"
done
