"""Normalize reusable multi-policy XP2P/Xray traffic steering models."""

from __future__ import annotations

from copy import deepcopy
from ipaddress import ip_address, ip_network
import re
from typing import Any

from ansible.errors import AnsibleFilterError


_ID_RE = re.compile(r"^[a-z][a-z0-9_-]*$")
_MATCH_FIELDS = {
    "domains": "domain",
    "ip_rules": "ip",
    "ipv4_cidrs": "ip",
    "source_ipv4_cidrs": "source",
    "inbound_tags": "inboundTag",
    "protocols": "protocol",
    "network": "network",
    "ports": "port",
}


def _mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise AnsibleFilterError(f"{name} must be a mapping")
    return value


def _list(value: Any, name: str) -> list[Any]:
    if not isinstance(value, list):
        raise AnsibleFilterError(f"{name} must be a list")
    return value


def _transport_catalog(transports: Any) -> dict[str, dict[str, Any]]:
    values = transports.values() if isinstance(transports, dict) else _list(transports, "transports")
    result: dict[str, dict[str, Any]] = {}
    for item in values:
        transport = _mapping(item, "transport")
        transport_id = str(transport.get("id") or "")
        if not transport_id or transport_id in result:
            raise AnsibleFilterError("every transport must have a unique id")
        result[transport_id] = deepcopy(transport)
    return result


def _outbound_tag(transport: dict[str, Any]) -> str:
    if transport.get("type") == "wan_direct" or transport.get("id") == "wan_direct":
        return "direct"
    dataplane = _mapping(transport.get("dataplane", {}), f"transport {transport.get('id')} dataplane")
    tag = str(dataplane.get("outbound_tag") or transport.get("outbound_tag") or "")
    if not tag:
        raise AnsibleFilterError(f"transport {transport.get('id')!r} has no outbound tag")
    return tag


def _cidr_contains(cidr: str, address: str) -> bool:
    try:
        return ip_address(address) in ip_network(cidr, strict=False)
    except ValueError:
        return False


def _match_rule(policy_id: str, match: dict[str, Any], outbound: str, match_index: int = 0) -> dict[str, Any]:
    rule_tag = f"secure-policy-{policy_id}"
    if match_index:
        rule_tag = f"{rule_tag}-match-{match_index + 1}"
    rule: dict[str, Any] = {
        "type": "field",
        "ruleTag": rule_tag,
        "outboundTag": outbound,
    }
    for source, target in _MATCH_FIELDS.items():
        value = match.get(source)
        if value in (None, [], ""):
            continue
        if source == "network":
            if value not in ("tcp", "udp", "tcp,udp"):
                raise AnsibleFilterError(f"policy {policy_id!r} has invalid network")
            rule[target] = value
            continue
        if source == "ports":
            values = value if isinstance(value, list) else [value]
            rule[target] = ",".join(str(item) for item in values)
            continue
        values = value if isinstance(value, list) else [value]
        if not all(isinstance(item, str) and item for item in values):
            raise AnsibleFilterError(f"policy {policy_id!r} match {source!r} must contain strings")
        rule[target] = values
    if set(rule) == {"type", "ruleTag", "outboundTag"}:
        raise AnsibleFilterError(f"policy {policy_id!r} has an empty match")
    return rule


def xp2p_policy_plan(model: Any, transports: Any) -> dict[str, Any]:
    """Return validated Xray fragments and independent failover policy metadata."""
    source = _mapping(model, "xp2p policy model")
    catalog = _transport_catalog(transports)
    policies = _list(source.get("traffic_policies", []), "traffic_policies")
    if not policies:
        raise AnsibleFilterError("traffic_policies must not be empty")

    endpoint_ips: list[str] = []
    underlay_endpoints: list[dict[str, str]] = []
    for transport_id, transport in catalog.items():
        endpoint = transport.get("endpoint", {})
        if isinstance(endpoint, dict) and endpoint.get("address"):
            address = str(endpoint["address"])
            try:
                ip_address(address)
            except ValueError as exc:
                raise AnsibleFilterError(f"transport endpoint address is invalid: {address}") from exc
            if address not in endpoint_ips:
                endpoint_ips.append(address)
                underlay = {"id": transport_id, "address": address}
                if endpoint.get("underlay_priority") is not None:
                    underlay["priority"] = int(endpoint["underlay_priority"])
                underlay_endpoints.append(underlay)

    direct_cidrs = list(source.get("direct_cidrs", []))
    if not all(isinstance(item, str) and item for item in direct_cidrs):
        raise AnsibleFilterError("direct_cidrs must contain CIDR strings")
    for endpoint_ip in endpoint_ips:
        if not any(_cidr_contains(cidr, endpoint_ip) for cidr in direct_cidrs):
            direct_cidrs.append(f"{endpoint_ip}/32")

    rules: list[dict[str, Any]] = []
    if direct_cidrs:
        rules.append({
            "type": "field",
            "ruleTag": "secure-policy-underlay-direct",
            "ip": direct_cidrs,
            "outboundTag": "direct",
        })

    policy_rules: list[dict[str, Any]] = []
    normalized_policies: list[dict[str, Any]] = []
    policy_candidates: dict[str, list[str]] = {}
    seen_ids: set[str] = set()
    needs_blackhole = False
    for raw_policy in policies:
        policy = _mapping(raw_policy, "traffic policy")
        policy_id = str(policy.get("id") or "")
        if not _ID_RE.fullmatch(policy_id) or policy_id in seen_ids:
            raise AnsibleFilterError(f"traffic policy id is invalid or duplicated: {policy_id!r}")
        seen_ids.add(policy_id)
        action = str(policy.get("action") or "route")
        if action not in ("route", "reject"):
            raise AnsibleFilterError(f"policy {policy_id!r} has unsupported action {action!r}")

        if action == "reject":
            candidate_ids: list[str] = []
            candidate_tags = ["blocked"]
            needs_blackhole = True
        else:
            candidate_ids = [str(item) for item in _list(policy.get("candidates", []), f"policy {policy_id} candidates")]
            if not candidate_ids:
                raise AnsibleFilterError(f"policy {policy_id!r} has no candidates")
            missing = [item for item in candidate_ids if item not in catalog]
            if missing:
                raise AnsibleFilterError(f"policy {policy_id!r} references unknown transports: {', '.join(missing)}")
            candidate_tags = [_outbound_tag(catalog[item]) for item in candidate_ids]
            if candidate_tags[-1] != "direct":
                raise AnsibleFilterError(f"policy {policy_id!r} must end with an explicit direct fallback")
            policy_candidates[policy_id] = candidate_tags

        if "matches" in policy:
            matches = _list(policy["matches"], f"policy {policy_id} matches")
            if not matches:
                raise AnsibleFilterError(f"policy {policy_id!r} matches must not be empty")
        else:
            matches = [policy.get("match", {})]
        for index, raw_match in enumerate(matches):
            match = _mapping(raw_match, f"policy {policy_id} match {index + 1}")
            policy_rules.append(_match_rule(policy_id, match, candidate_tags[0], index))
        normalized_policies.append({
            "id": policy_id,
            "action": action,
            "candidate_ids": candidate_ids,
            "candidate_tags": candidate_tags,
            "dead_after_failures": int(policy.get("dead_after_failures", 3)),
            "restore_after_successes": int(policy.get("restore_after_successes", 3)),
        })

    probe_rules: list[dict[str, Any]] = []
    for transport_id, transport in catalog.items():
        tag = _outbound_tag(transport)
        if tag == "direct":
            continue
        for index, probe in enumerate(transport.get("probes", []) or []):
            if not isinstance(probe, dict) or probe.get("type") != "socks_http":
                continue
            url = str(probe.get("url") or "")
            match = re.match(r"^https?://([^/:]+)", url)
            if not match:
                raise AnsibleFilterError(f"transport {transport_id!r} has an invalid probe URL")
            probe_rules.append({
                "type": "field",
                "ruleTag": f"secure-probe-{transport_id}-{index + 1}",
                "domain": [f"full:{match.group(1).lower()}"],
                "outboundTag": tag,
            })

    final_id = str(source.get("final_transport") or "wan_direct")
    if final_id not in catalog:
        raise AnsibleFilterError(f"final transport {final_id!r} is not defined")
    final_tag = _outbound_tag(catalog[final_id])
    # Candidate probes must precede application policies so every candidate can
    # be measured independently even while another candidate is selected.
    rules.extend(probe_rules)
    rules.extend(policy_rules)
    rules.append({
        "type": "field",
        "ruleTag": "secure-policy-final",
        # XP2P 0.3.5 service apply rejects the "network" rule field on some
        # builds; a full port range matches every TCP/UDP flow the same way.
        "port": "1-65535",
        "outboundTag": final_tag,
    })

    outbounds = []
    if needs_blackhole:
        outbounds.append({"tag": "blocked", "protocol": "blackhole", "settings": {"response": {"type": "none"}}})

    return {
        "routing_fragment": {"rules": rules},
        "outbounds_fragment": {"outbounds": outbounds},
        "policies": normalized_policies,
        "policy_candidates": policy_candidates,
        "transport_catalog": catalog,
        "endpoint_ips": endpoint_ips,
        "underlay_endpoints": underlay_endpoints,
    }


class FilterModule:
    def filters(self) -> dict[str, Any]:
        return {"xp2p_policy_plan": xp2p_policy_plan}
