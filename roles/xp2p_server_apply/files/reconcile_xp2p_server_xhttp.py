#!/usr/bin/env python3
"""Reconcile the single [server.xhttp] table in XP2P Desired TOML."""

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


TABLE_RE = re.compile(r"^(?P<indent>\s*)\[\[?[^]]+\]\]?\s*$")
XHTTP_RE = re.compile(r"^(?P<indent>\s*)\[server\.xhttp\]\s*$")


def _toml_check(text: str) -> None:
    if tomllib is not None:
        tomllib.loads(text)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    parser.add_argument("--path", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--mode", required=True)
    return parser.parse_args()


def toml_string(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def main() -> int:
    args = parse_args()
    config_path = Path(args.config)
    original = config_path.read_bytes()
    _toml_check(original.decode("utf-8"))
    lines = original.decode("utf-8").splitlines(keepends=True)

    headers = [(index, match) for index, line in enumerate(lines) if (match := XHTTP_RE.match(line.rstrip("\r\n")))]
    if not headers:
        # A fresh `xp2p server install` does not write the table; create it
        # as the first sub-table of [server].
        server = next((i for i, line in enumerate(lines) if line.strip() == "[server]"), None)
        if server is None:
            raise SystemExit("expected a [server] table")
        insert_at = next(
            (i for i in range(server + 1, len(lines)) if TABLE_RE.match(lines[i].rstrip("\r\n"))),
            len(lines),
        )
        lines[insert_at:insert_at] = ["  [server.xhttp]\n", "\n"]
        headers = [(insert_at, XHTTP_RE.match("  [server.xhttp]"))]
    if len(headers) != 1:
        raise SystemExit(f"expected exactly one [server.xhttp] table, found {len(headers)}")

    start, header = headers[0]
    header_indent = len(header.group("indent"))
    end = len(lines)
    for index in range(start + 1, len(lines)):
        match = TABLE_RE.match(lines[index].rstrip("\r\n"))
        if match and len(match.group("indent")) <= header_indent:
            end = index
            break

    desired = {"path": args.path, "host": args.host, "mode": args.mode}
    found: set[str] = set()
    option_indent = " " * (header_indent + 2)
    for index in range(start + 1, end):
        match = re.match(r"^\s*(path|host|mode)\s*=", lines[index])
        if not match:
            continue
        key = match.group(1)
        lines[index] = f"{option_indent}{key} = {toml_string(desired[key])}\n"
        found.add(key)

    missing = [key for key in ("path", "host", "mode") if key not in found]
    if missing:
        lines[end:end] = [f"{option_indent}{key} = {toml_string(desired[key])}\n" for key in missing]

    updated = "".join(lines).encode("utf-8")
    _toml_check(updated.decode("utf-8"))
    if updated == original:
        print("changed=false")
        return 0

    current_mode = config_path.stat().st_mode & 0o777
    with tempfile.NamedTemporaryFile(dir=config_path.parent, delete=False) as handle:
        temporary_path = Path(handle.name)
        handle.write(updated)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temporary_path, current_mode)
    os.replace(temporary_path, config_path)
    print("changed=true")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
