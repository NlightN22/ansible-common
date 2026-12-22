#!/usr/bin/env python3
"""Save a verified external OpenWrt recovery archive over SSH."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tarfile


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("host", "address", "user", "key"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--known-hosts")
    parser.add_argument("--output-root", default="/var/backups/openwrt-model-reconcile")
    args = parser.parse_args()

    if not re.fullmatch(r"[A-Za-z0-9_.-]+", args.host):
        parser.error("Invalid inventory host identifier")

    directory = Path(args.output_root) / args.host
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    target = directory / f"{stamp}.tar.gz"
    partial = target.with_suffix(target.suffix + ".part")
    command = (
        "set -eu; set -- /etc/config /etc/init.d; "
        "for path in /usr/local/sbin /etc/sing-box /etc/xp2p/config-client "
        "/etc/xp2p/xp2p-client.toml /etc/xp2p/dns-forward-state.json /etc/three-x-ui-openwrt-routing /etc/xp2p-policy /usr/libexec/xp2p-policy /usr/libexec/openwrt-intercept-control /etc/openwrt-multiwan /usr/libexec/openwrt-multiwan /usr/libexec/openwrt-route-control /usr/libexec/openwrt-underlay-recovering; do "
        '[ ! -e "$path" ] || set -- "$@" "$path"; done; '
        "if [ -f /usr/libexec/openwrt-route-control-runtime ]; then "
        'set -- "$@" /usr/libexec/openwrt-route-control-runtime; fi; '
        'tar -czf - "$@"'
    )
    ssh_command = [
        "ssh",
        "-i",
        args.key,
        "-p",
        str(args.port),
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
    ]
    if args.known_hosts:
        ssh_command.extend(["-o", f"UserKnownHostsFile={args.known_hosts}"])
    ssh_command.extend([f"{args.user}@{args.address}", command])

    try:
        with os.fdopen(
            os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
        ) as output:
            subprocess.run(ssh_command, stdout=output, check=True, timeout=120)
        with tarfile.open(partial, "r:gz") as archive:
            names = archive.getnames()
            if "etc/config/network" not in names or "etc/config/firewall" not in names:
                raise RuntimeError("Recovery archive is missing required UCI files")
            for member in archive:
                if member.isfile():
                    content = archive.extractfile(member)
                    if content is None:
                        raise RuntimeError(f"Cannot verify archive member: {member.name}")
                    with content:
                        while content.read(1024 * 1024):
                            pass
        digest = hashlib.sha256(partial.read_bytes()).hexdigest()
        partial.rename(target)
        checksum = target.with_suffix(target.suffix + ".sha256")
        checksum.write_text(f"{digest}  {target.name}\n", encoding="utf-8")
        checksum.chmod(0o600)
    except Exception:
        partial.unlink(missing_ok=True)
        raise

    print(f"{target} sha256={digest}")


if __name__ == "__main__":
    main()
