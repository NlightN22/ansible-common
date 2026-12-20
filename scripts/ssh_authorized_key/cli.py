#!/usr/bin/env python3
"""Install, verify, and optionally remove managed SSH authorized keys."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from inventory import list_hosts, resolve_host_info
from remote import diagnose_script, install_script, remove_script, run_ssh, verify_script


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Install or replace an SSH public key on hosts selected from Ansible inventory.",
    )
    parser.add_argument("--key", "-k", type=Path, required=True)
    parser.add_argument("--connect-key", type=Path, help="Connection identity; otherwise use SSH configuration or agent.")
    parser.add_argument("--verify-key", type=Path, help="Verification identity; defaults to --connect-key.")
    parser.add_argument("--legacy-key", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--legacy-connect-key", type=Path, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--remove-key", type=Path, default=None)
    parser.add_argument("--inventory", "-i", type=Path, required=True)
    parser.add_argument("--hosts", default="all")
    parser.add_argument("--limit", "-l", default="")
    parser.add_argument("--user", "-u", default=None)
    parser.add_argument("--platform", choices=("auto", "openwrt", "linux", "freebsd", "pfsense"), default="auto")
    parser.add_argument("--authorized-keys-path", default="")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--debug", action="store_true")
    return parser.parse_args()


def require_file(path: Path, label: str) -> None:
    if not path.is_file():
        raise SystemExit(f"{label} not found: {path}")


def fingerprint(path: Path | None) -> str:
    import subprocess

    if path is None:
        return "SSH configuration or agent"
    result = subprocess.run(["ssh-keygen", "-lf", str(path)], text=True, capture_output=True)
    return result.stdout.strip() if result.returncode == 0 else "unavailable"


def print_debug(args: argparse.Namespace, remove_key: str) -> None:
    if not args.debug:
        return
    print(f"DEBUG local public key: {args.key}")
    print(f"DEBUG local public key fingerprint: {fingerprint(args.key)}")
    print(f"DEBUG connection private key: {args.connect_key}")
    print(f"DEBUG connection private key fingerprint: {fingerprint(args.connect_key)}")
    print(f"DEBUG verification private key: {args.verify_key}")
    print(f"DEBUG verification private key fingerprint: {fingerprint(args.verify_key)}")
    if args.remove_key:
        print(f"DEBUG removal public key: {args.remove_key}")
        print(f"DEBUG removal public key fingerprint: {fingerprint(args.remove_key)}")
    else:
        print("DEBUG removal public key: none")


def run_remote_diagnostic(
    args: argparse.Namespace,
    host: str,
    address: str,
    port: int,
    user: str,
    public_key: str,
) -> None:
    print(f"--- Diagnostic for {host} ({user}@{address}:{port}) ---", flush=True)
    diagnostic = diagnose_script(public_key, args.platform, args.authorized_keys_path)
    result = run_ssh(address, port, user, args.connect_key, diagnostic)
    if result.returncode != 0:
        print(f"Diagnostic failed for {host} ({user}@{address}:{port})")


def process_host(args: argparse.Namespace, host: str, public_key: str, remove_key: str) -> bool:
    address, port, inventory_user, source = resolve_host_info(args.inventory, host)
    user = args.user or inventory_user or "root"

    print(
        f"=== Installing key on {host} ({user}@{address}:{port}, platform: {args.platform}, address: {source}) ===",
        flush=True,
    )
    print_debug(args, remove_key)

    if args.dry_run:
        print(f"DRY RUN: would install {args.key} using {args.connect_key}")
        print(f"DRY RUN: would verify key-only login using {args.verify_key}")
        if remove_key:
            print(f"DRY RUN: would remove {args.remove_key} after successful key-only verification")
        print()
        return True

    install = install_script(public_key, args.platform, args.authorized_keys_path, args.debug)
    result = run_ssh(address, port, user, args.connect_key, install)
    if result.returncode != 0:
        run_remote_diagnostic(args, host, address, port, user, public_key)
        print(f"FAILED: {host} ({user}@{address}:{port})")
        return False

    verify = run_ssh(address, port, user, args.verify_key, verify_script(), key_only=True)
    if verify.returncode != 0:
        run_remote_diagnostic(args, host, address, port, user, public_key)
        print(f"FAILED: {host} ({user}@{address}:{port}) key-only verification failed")
        return False

    if remove_key:
        removal = remove_script(remove_key, args.platform, args.authorized_keys_path)
        result = run_ssh(address, port, user, args.verify_key, removal, key_only=True)
        if result.returncode != 0:
            print(f"FAILED: {host} ({user}@{address}:{port}) removal of legacy key failed")
            return False

    print(f"OK: {host} ({user}@{address}:{port})")
    print()
    return True


def main() -> int:
    args = parse_args()
    require_file(args.key, "Public key")
    if args.connect_key:
        require_file(args.connect_key, "Connection private key")
    args.verify_key = args.verify_key or args.connect_key
    if args.verify_key is None:
        raise SystemExit("Provide --verify-key or --connect-key for key-only verification.")
    require_file(args.verify_key, "Verification private key")
    if args.remove_key:
        require_file(args.remove_key, "Removal public key")

    hosts = list_hosts(args.inventory, args.hosts, args.limit)
    if not hosts:
        raise SystemExit(f"No hosts matched Ansible pattern {args.hosts!r}.")

    public_key = args.key.read_text(encoding="utf-8").strip()
    remove_key = args.remove_key.read_text(encoding="utf-8").strip() if args.remove_key else ""
    failures = sum(not process_host(args, host, public_key, remove_key) for host in hosts)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
