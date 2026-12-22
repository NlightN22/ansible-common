"""Model and drift planning for native XP2P client DNS forwarding."""

import re
from ipaddress import ip_address

from ansible.errors import AnsibleFilterError


def xp2p_dns_forward_plan(desired, observed):
    """Reconcile only declared domains; never remove other owners' entries."""
    if not isinstance(desired, list) or not isinstance(observed, dict):
        raise AnsibleFilterError("DNS forwards must be a list and observations a mapping")
    state = observed.get("state", {}).get("entries", {})
    listing = observed.get("listing", {})
    listing = listing.get("result", listing)
    if not isinstance(state, dict) or not isinstance(listing.get("entries", []), list):
        raise AnsibleFilterError("Unsupported XP2P DNS forward observation schema")
    servers = observed.get("servers", "").split()
    changes, normalized, seen = [], [], set()
    for item in desired:
        if not isinstance(item, dict):
            raise AnsibleFilterError("Each DNS forward must be a mapping")
        domain = str(item.get("domain", "")).lower().rstrip(".")
        if (len(domain) > 253 or not domain or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in domain.split(".")
        ) or domain in seen):
            raise AnsibleFilterError("DNS domains must be valid and unique")
        seen.add(domain)
        operation = item.get("state", "present")
        if operation not in ("present", "absent") or not isinstance(item.get("intercept", False), bool):
            raise AnsibleFilterError("Invalid DNS forward state or intercept flag")
        entry = {"domain": domain, "state": operation, "intercept": item.get("intercept", False)}
        old = state.get(domain)
        listed = any(row.get("domain") == domain for row in listing.get("entries", []))
        if operation == "absent":
            # Interception is global in XP2P; removing one domain never disables it.
            changed = old is not None or listed
        else:
            target = str(item.get("target", ""))
            try:
                address, port = target.rsplit(":", 1)
                address = str(ip_address(address))
                if ":" in address or not port.isdecimal() or not 1 <= int(port) <= 65535:
                    raise ValueError()
            except ValueError:
                raise AnsibleFilterError("DNS target must be an IPv4 address:port") from None
            entry["target"] = f"{address}:{int(port)}"
            changed = (not listed or old is None or old.get("target") != entry["target"]
                       or f"/{domain}/{(old or {}).get('server', '')}" not in servers
                       or entry["intercept"] and not listing.get("intercept_enabled", False))
        normalized.append(entry)
        if changed:
            changes.append(entry)
    return {"entries": normalized, "changes": changes}


class FilterModule:
    def filters(self):
        return {"xp2p_dns_forward_plan": xp2p_dns_forward_plan}
