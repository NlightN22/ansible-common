"""Validate the opt-in runtime contract for an independently routed XP2P client."""

from copy import deepcopy
from ipaddress import ip_address, ip_network
import re
from urllib.parse import urlsplit

from ansible.errors import AnsibleFilterError


PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "127.0.0.0/8", "100.64.0.0/10"]


def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", value):
        raise AnsibleFilterError("Invalid runtime section or interface identifier")
    return value


def positive(value, label, maximum=65535):
    if isinstance(value, bool):
        raise AnsibleFilterError(f"{label} must be a positive integer")
    try:
        result = int(value)
    except (ValueError, TypeError):
        raise AnsibleFilterError(f"{label} must be a positive integer") from None
    if not 1 <= result <= maximum:
        raise AnsibleFilterError(f"{label} is outside its allowed range")
    return result


def xp2p_policy_runtime(router, plan):
    dataplane = router.get("dataplane", {})
    intercept = deepcopy(dataplane.get("intercept", {}))
    if not intercept.get("enabled", False):
        return {"enabled": False}
    xp2p = dataplane.get("xp2p", {})
    guard = intercept.get("failover", {})
    result = {
        "enabled": True, "id": identifier(router["id"]),
        "routing_file": xp2p.get("routing_file", ""),
        "live_file": "/etc/xp2p/.state/live/config-client/xray.json",
        "interval_seconds": positive(guard.get("interval_seconds", 10), "interval_seconds", 3600),
        "dead_after_failures": positive(guard.get("dead_after_failures", 3), "dead_after_failures"),
        "restore_after_successes": positive(guard.get("restore_after_successes", 3), "restore_after_successes"),
        "policies": [], "transports": {},
    }
    if not result["routing_file"].startswith("/") or "/.state/" in result["routing_file"]:
        raise AnsibleFilterError("Runtime must publish a Desired routing fragment, never a live config")
    mark = str(intercept.get("fwmark", "0x66"))
    if not re.fullmatch(r"0x[0-9a-fA-F]{1,8}", mark) or int(mark, 16) == 0:
        raise AnsibleFilterError("intercept.fwmark must be a nonzero hexadecimal mark")
    result["intercept"] = {
        "fwmark": mark, "table": positive(intercept.get("table", 100), "intercept.table"),
        "priority": positive(intercept.get("priority", 100), "intercept.priority", 32765),
        "interface": identifier(intercept.get("interface", "xp2pc")),
        "lan_interface": identifier(intercept.get("lan_interface", "br-lan")),
        "lan_zone": identifier(intercept.get("lan_zone", "lan")),
        "zone": identifier(intercept.get("zone", "xp2p_mgmt")),
        "rule_section": identifier(intercept.get("rule_section", "xp2pc_lan_intercept")),
        "route_section": identifier(intercept.get("route_section", "xp2pc_lan_intercept_default")),
        "firewall_rule_section": identifier(intercept.get("firewall_rule_section", "xp2pc_lan_intercept_mark")),
    }
    if result["intercept"]["table"] in (253, 254, 255):
        raise AnsibleFilterError("Intercept may not own a system routing table")
    cidrs = PRIVATE + list(intercept.get("private_cidrs", [])) + list(intercept.get("local_destination_exclusions", []))
    # Router-originated XP2P traffic is never marked (LAN source only), so
    # LAN destinations equal to hub endpoints may opt in to policy steering.
    steerable = {str(ip_address(a)) for a in intercept.get("steer_endpoint_destinations", [])}
    cidrs += [str(ip_address(address)) + "/32" for address in plan["endpoint_ips"]
              if str(ip_address(address)) not in steerable]
    try:
        networks = [ip_network(value, strict=False) for value in cidrs]
        if any(network.version != 4 or network.prefixlen == 0 for network in networks):
            raise ValueError()
        result["intercept"]["private_cidrs"] = sorted(set(str(network) for network in networks))
    except ValueError:
        raise AnsibleFilterError("Intercept exclusions must be bounded IPv4 networks") from None
    routed = []
    for value in intercept.get("routed_cidrs", []):
        try:
            network = ip_network(value, strict=False)
        except ValueError:
            raise AnsibleFilterError("intercept.routed_cidrs must contain IPv4 networks") from None
        if network.version != 4 or network.prefixlen == 0 or not network.is_private:
            raise AnsibleFilterError("intercept.routed_cidrs must be bounded private IPv4 networks")
        routed.append(str(network))
    result["intercept"]["routed_cidrs"] = sorted(set(routed))
    seen_hosts = {}
    for transport_id, transport in plan["transport_catalog"].items():
        if transport.get("type") == "wan_direct":
            continue
        probes = [deepcopy(probe) for probe in transport.get("probes", []) if probe.get("type") == "socks_http"]
        if len(probes) < 3 or len({probe.get("url") for probe in probes}) != len(probes):
            raise AnsibleFilterError(f"Transport {transport_id} needs at least three unique SOCKS HTTP probes")
        for probe in probes:
            url = urlsplit(probe.get("url", ""))
            if url.scheme not in ("http", "https") or not url.hostname or url.username or url.password:
                raise AnsibleFilterError("Probe URLs must be HTTP(S) without embedded credentials")
            owner = seen_hosts.setdefault(url.hostname.lower(), transport_id)
            if owner != transport_id:
                raise AnsibleFilterError("Simultaneously measured transports must use different probe hosts")
            if "expected_public_ip" in probe:
                ip_address(probe["expected_public_ip"])
            elif "expected_status" in probe:
                if not 100 <= int(probe["expected_status"]) <= 599:
                    raise AnsibleFilterError("Invalid expected probe status")
            else:
                raise AnsibleFilterError("Each probe needs expected_public_ip or expected_status")
        policy = transport.get("probe_policy", {})
        required = positive(policy.get("required_successes"), "probe quorum", len(probes))
        result["transports"][transport_id] = {
            "tag": transport.get("dataplane", {}).get("outbound_tag") or transport.get("outbound_tag"),
            "socks_port": positive(transport.get("dataplane", {}).get("socks_port", xp2p.get("socks_port", 51180)), "socks_port"),
            "timeout_seconds": positive(policy.get("timeout_seconds", 5), "probe timeout", 30),
            "required_successes": required, "probes": probes,
        }
    for policy in plan["policies"]:
        if policy["action"] != "route":
            continue
        policy_id = policy["id"]
        if policy_id in ("final", "underlay-direct") or re.search(r"-match-[0-9]+$", policy_id):
            raise AnsibleFilterError("Policy id collides with reserved rule tags")
        normalized = deepcopy(policy)
        normalized["rule_tags"] = [rule["ruleTag"] for rule in plan["routing_fragment"]["rules"]
            if rule["ruleTag"] == "secure-policy-" + policy_id or rule["ruleTag"].startswith("secure-policy-" + policy_id + "-match-")]
        for threshold in ("dead_after_failures", "restore_after_successes"):
            normalized[threshold] = positive(normalized[threshold], threshold)
        result["policies"].append(normalized)
    if not result["policies"] or not result["transports"]:
        raise AnsibleFilterError("Intercept requires at least one measured proxy policy")
    return result


class FilterModule:
    def filters(self):
        return {"xp2p_policy_runtime": xp2p_policy_runtime}
