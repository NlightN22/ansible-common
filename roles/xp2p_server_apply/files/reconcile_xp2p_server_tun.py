#!/usr/bin/env python3
"""Reconcile XP2P server TUN identity without changing its enabled mode."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import tempfile
try:
    import tomllib
except ModuleNotFoundError:  # Python < 3.11 (for example Ubuntu 22.04)
    try:
        import tomli as tomllib
    except ModuleNotFoundError:
        tomllib = None



def _toml_check(text: str) -> None:
    if tomllib is not None:
        tomllib.loads(text)

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--address", required=True)
    args = parser.parse_args()

    path = Path(args.config)
    original = path.read_text(encoding="utf-8")
    _toml_check(original)
    lines = original.splitlines(keepends=True)
    in_server = False
    found: set[str] = set()
    desired = {"tun_name": args.name, "tun_addr": args.address}
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped == "[server]":
            in_server = True
            continue
        if in_server and stripped.startswith("["):
            in_server = False
        if not in_server:
            continue
        match = re.match(r"^(\s*)(tun_name|tun_addr)\s*=", line)
        if match:
            key = match.group(2)
            value = desired[key].replace("\\", "\\\\").replace('"', '\\"')
            lines[index] = f'{match.group(1)}{key} = "{value}"\n'
            found.add(key)
    if found != set(desired):
        raise SystemExit(f"missing XP2P server TUN keys: {sorted(set(desired) - found)}")
    updated = "".join(lines)
    _toml_check(updated)
    if updated == original:
        print("changed=false")
        return 0
    mode = path.stat().st_mode & 0o777
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False, encoding="utf-8") as handle:
        temporary = Path(handle.name)
        handle.write(updated)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temporary, mode)
    os.replace(temporary, path)
    print("changed=true")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
