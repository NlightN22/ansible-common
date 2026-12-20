# Install an SSH authorized key

## Standalone target bootstrap

Run as root directly on a Linux or OpenWrt target. The downloaded script is
self-contained POSIX shell; it needs neither Python nor Ansible on the target.

```sh
curl -fsSL https://raw.githubusercontent.com/NlightN22/ansible-common/main/scripts/install-ssh-authorized-key.sh \
  | sh -s -- --key 'PUBLIC_KEY'
```

Replace `PUBLIC_KEY` with the complete public key line, not a private key or
a filename. Replace `main` in the URL with a published commit SHA to pin the
bootstrap implementation.

The script detects OpenWrt through `/etc/openwrt_release`. Linux uses
`/root/.ssh/authorized_keys`; OpenWrt uses `/etc/dropbear/authorized_keys`.
Use `--platform linux` or `--platform openwrt` to override detection, or
`--authorized-keys-path PATH` for an explicit target file. `--dry-run` shows
the selected path without writing files.

Installation preserves existing entries, separates a missing final newline,
and avoids duplicates when the same key has a different comment. Existing
restrictions on a matching key are preserved. The key directory is owned by
root with mode `700`; the file is owned by root with mode `600`. Concurrent
installations serialize through a short-lived directory lock. Symlink targets
are rejected instead of being overwritten. No SSH service restart is needed.

From a checkout, select standalone mode explicitly with `--bootstrap`, or
pass an inline key with `--key`.

## Inventory controller

The same checked-out entry point retains the Python inventory workflow:

```sh
scripts/install-ssh-authorized-key.sh \
  --inventory /path/to/inventory \
  --hosts selected-host \
  --key /path/to/public-key.pub \
  --connect-key /path/to/connection-private-key \
  --verify-key /path/to/installed-key-private-key
```

Python 3, PyYAML, Ansible, and an SSH client are required on the controller.
The inventory and public key must be supplied explicitly. A missing
`--connect-key` uses the controller's SSH configuration or agent;
`--verify-key` defaults to an explicitly supplied connection key. Key-only
verification must have an explicit identity. Optional removal of another key
still happens only after successful verification of the installed identity.

Keep environment-specific key paths and inventory defaults in the consuming
repository's wrapper rather than this shared tool. Existing platform support
for FreeBSD and pfSense remains available in inventory mode.
