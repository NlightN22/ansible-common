"""Ansible inventory host selection and management address resolution."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import yaml


DEFAULT_PATH_ORDER = ("vpn", "lan", "dns", "public")


def run_json(command: list[str]) -> dict[str, Any]:
    result = subprocess.run(command, check=True, text=True, capture_output=True)
    data = json.loads(result.stdout)
    return data if isinstance(data, dict) else {}


def inventory_root(inventory: Path) -> Path:
    return inventory.parent if inventory.is_file() else inventory


def list_hosts(inventory: Path, host_pattern: str, limit: str = "") -> list[str]:
    command = ["ansible", host_pattern, "-i", str(inventory), "--list-hosts"]
    if limit:
        command.extend(["--limit", limit])
    result = subprocess.run(command, check=True, text=True, capture_output=True)
    return [line.strip() for line in result.stdout.splitlines()[1:] if line.strip()]


def host_vars(inventory: Path, host: str) -> dict[str, Any]:
    return run_json(["ansible-inventory", "-i", str(inventory), "--host", host])


def load_yaml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    with path.open("r", encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle) or {}
    return loaded if isinstance(loaded, dict) else {}


def resolve_host_info(inventory: Path, host: str) -> tuple[str, int, str, str]:
    data = host_vars(inventory, host)
    address = str(data.get("ansible_host") or "")
    port = int(data.get("ansible_port") or 22)
    user = str(data.get("ansible_user") or "")
    if address:
        return address, port, user, "ansible_host"

    overrides_path = inventory_root(inventory) / "models" / "hosts" / "management_overrides.yml"
    overrides = load_yaml(overrides_path).get("management_overrides") or {}
    override = overrides.get(host) or {}
    if isinstance(override, dict):
        path_order = override.get("preferred_paths") or DEFAULT_PATH_ORDER
        declared = override.get("declared_addresses") or {}
        for path_name in path_order:
            if path_name == "dns" and override.get("dns_name"):
                return str(override["dns_name"]), port, user, "management_overrides dns_name"
            for item in declared.get(path_name) or []:
                candidate = item.get("address") if isinstance(item, dict) else item
                if candidate:
                    source = f"management_overrides declared_addresses.{path_name}"
                    return str(candidate), port, user, source

    return host, port, user, "inventory_hostname"
