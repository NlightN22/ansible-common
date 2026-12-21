"""XP2P model helpers for architecture filter plugins."""

from __future__ import annotations

from copy import deepcopy
from ipaddress import ip_interface, ip_network
import re
from typing import Any
from urllib.parse import quote, urlencode

from ansible.errors import AnsibleFilterError


def _as_mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise AnsibleFilterError(f"{name} must be a mapping")
    return value


def _deep_merge(base: Any, override: Any) -> Any:
    if isinstance(base, dict) and isinstance(override, dict):
        merged = deepcopy(base)
        for key, value in override.items():
            merged[key] = _deep_merge(merged[key], value) if key in merged else deepcopy(value)
        return merged
    return deepcopy(override)


def _entity_id(entity: dict[str, Any], fallback: str) -> str:
    for field in ("id", "name", "host", "host_id", "hostname"):
        value = entity.get(field)
        if isinstance(value, str) and value:
            return value
    return fallback


def _mapping_from_peer_list(peers: Any) -> dict[str, Any]:
    if isinstance(peers, dict):
        return peers
    if not isinstance(peers, list):
        return {}
    result = {}
    for index, peer in enumerate(peers):
        if not isinstance(peer, dict):
            continue
        peer_id = _entity_id(peer, f"peer_{index + 1}")
        result[peer_id] = peer
    return result


def _network(model: dict[str, Any], network_id: str) -> Any:
    networks = model.get("networks", {})
    if not isinstance(networks, dict):
        return None
    return networks.get(network_id)


def _network_hub(network: dict[str, Any]) -> Any:
    return _as_mapping(network, "network").get("hub")


def _network_peers(network: dict[str, Any]) -> dict[str, Any]:
    return _mapping_from_peer_list(_as_mapping(network, "network").get("peers", {}))


def _is_hub(network: dict[str, Any], node_id: str) -> bool:
    return _network_hub(network) == node_id


def _network_hub_member(network: dict[str, Any]) -> dict[str, Any]:
    source = network.get("source", {})
    hub_member = source.get("hub") if isinstance(source, dict) else None
    if isinstance(hub_member, dict):
        return _deep_merge({"role": "hub", "host": network.get("hub")}, hub_member)
    return {"role": "hub", "host": network.get("hub")}


def _network_member(network: dict[str, Any], node_id: str) -> dict[str, Any] | None:
    network = _as_mapping(network, "network")
    if _is_hub(network, node_id):
        return _network_hub_member(network)
    for peer_id, peer in _network_peers(network).items():
        if not isinstance(peer, dict):
            peer = {"id": peer_id, "host": peer_id}
        if peer_id == node_id or peer.get("host") == node_id:
            return _deep_merge({"id": peer_id, "host": peer.get("host", peer_id)}, peer)
    return None


def _slug(value: Any) -> str:
    text = str(value or "").lower()
    result = []
    previous_dash = False
    for character in text:
        if "a" <= character <= "z" or "0" <= character <= "9":
            result.append(character)
            previous_dash = False
        elif not previous_dash:
            result.append("-")
            previous_dash = True
    return "".join(result).strip("-")


def _server_host(source: dict[str, Any], hub: Any) -> Any:
    server = source.get("server")
    if isinstance(server, dict) and server.get("host"):
        return server.get("host")
    if isinstance(server, str) and server:
        return server
    return source.get("server_host") or hub


def _endpoint_tag(host: Any) -> str:
    return f"proxy-{_slug(host)}"


def _host_cidr(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise AnsibleFilterError(f"{field} is required")
    try:
        interface = ip_interface(value)
    except ValueError as error:
        raise AnsibleFilterError(f"{field} must be an IP interface CIDR: {error}") from error
    return f"{interface.ip}/{interface.max_prefixlen}"


def _tunnel_contract(network: dict[str, Any]) -> dict[str, Any]:
    source = network.get("source", {}) if isinstance(network.get("source"), dict) else {}
    tunnel = source.get("tunnel", network.get("tunnel"))
    if not isinstance(tunnel, dict):
        raise AnsibleFilterError("XP2P tunnel model must define tunnel as a mapping")
    if tunnel.get("mode") not in {"tun", "proxy"}:
        raise AnsibleFilterError("XP2P tunnel.mode must be 'tun' or 'proxy'")
    if tunnel.get("routing_mode") not in {"split", "full"}:
        raise AnsibleFilterError("XP2P tunnel.routing_mode must be 'split' or 'full'")
    for role in ("client", "server"):
        settings = tunnel.get(role)
        if not isinstance(settings, dict) or not settings.get("interface"):
            raise AnsibleFilterError(f"XP2P tunnel.{role}.interface is required")
        _host_cidr(settings.get("address"), f"XP2P tunnel.{role}.address")
    return deepcopy(tunnel)


def _routed_prefixes(peer: dict[str, Any], peer_id: str) -> list[dict[str, Any]]:
    prefixes = peer.get("routed_prefixes", [])
    if not isinstance(prefixes, list):
        raise AnsibleFilterError(f"XP2P client {peer_id}.routed_prefixes must be a list")
    result = []
    for index, prefix in enumerate(prefixes):
        if not isinstance(prefix, dict):
            raise AnsibleFilterError(
                f"XP2P client {peer_id}.routed_prefixes[{index}] must be a mapping"
            )
        cidr = prefix.get("cidr")
        try:
            normalized = str(ip_network(cidr, strict=True))
        except (TypeError, ValueError) as error:
            raise AnsibleFilterError(
                f"XP2P client {peer_id}.routed_prefixes[{index}].cidr must be a network CIDR: {error}"
            ) from error
        item = deepcopy(prefix)
        item["cidr"] = normalized
        result.append(item)
    return result


def _first_member_for_host(members: Any, node_id: str) -> dict[str, Any] | None:
    for member_id, member in _mapping_from_peer_list(members).items():
        if not isinstance(member, dict):
            member = {"id": member_id, "host": member_id}
        if member_id == node_id or member.get("host") == node_id:
            return _deep_merge({"id": member_id, "host": member.get("host", member_id)}, member)
    return None


def _endpoint_intent_from_xp2p(network_id: str, network: dict[str, Any], node_id: str) -> dict[str, Any] | None:
    client = _first_member_for_host(network.get("peers", network.get("clients", [])), node_id)
    if client is None:
        return None
    source = network.get("source", {})
    if not isinstance(source, dict):
        source = {}
    host_name = network.get("endpoint_name") or source.get("endpoint_name") or network.get("server") or network.get("hub")
    address = network.get("endpoint_address") or source.get("endpoint_address") or network.get("endpoint_host") or source.get("endpoint_host") or host_name
    host = host_name
    tag = network.get("outbound_tag") or source.get("outbound_tag") or _endpoint_tag(network.get("endpoint_name") or host)
    client_defaults = network.get("client", {})
    if not isinstance(client_defaults, dict):
        client_defaults = {}
    xhttp = client.get("xhttp", client_defaults.get("xhttp", network.get("xhttp")))
    profile = client.get("profile") or client_defaults.get("profile") or network.get("profile") or source.get("profile")
    if not profile and isinstance(network.get("server"), dict):
        profile = network["server"].get("profile")
    return {
        "tag": tag,
        "host": host,
        "address": address,
        "port": network.get("endpoint_port") or source.get("endpoint_port"),
        "server_name": network.get("server_name") or source.get("server_name") or network.get("endpoint_name") or host,
        "sni": network.get("server_name") or source.get("server_name") or network.get("endpoint_name") or host,
        "user": client.get("user") or client.get("email") or client.get("id") or client.get("host"),
        "password": client.get("password"),
        "mode": client.get("mode") or client_defaults.get("mode") or "proxy",
        "profile": profile or "trojan-tls",
        "protocol": client.get("protocol") or client_defaults.get("protocol") or network.get("protocol") or source.get("protocol") or ("vless" if profile == "vless-xhttp-tls" else "trojan"),
        "transport": client.get("transport") or client_defaults.get("transport") or ("xhttp" if profile == "vless-xhttp-tls" else "tcp"),
        "security": client.get("security") or client_defaults.get("security") or "tls",
        "flow": client.get("flow", client_defaults.get("flow", "")),
        "xhttp": deepcopy(xhttp) if isinstance(xhttp, dict) else None,
        "source": f"xp2p:{network_id}",
        "state": client.get("state", "present"),
    }


def _endpoint_intent_from_xray_overlay(network_id: str, network: dict[str, Any], node_id: str) -> dict[str, Any] | None:
    client = _first_member_for_host(network.get("peers", network.get("clients", [])), node_id)
    if client is None:
        return None
    source = network.get("source", {})
    if not isinstance(source, dict):
        source = {}
    endpoint = network.get("endpoint") if isinstance(network.get("endpoint"), dict) else source.get("endpoint", {})
    if not isinstance(endpoint, dict):
        endpoint = {}
    panel = network.get("panel") if isinstance(network.get("panel"), dict) else source.get("panel", {})
    if not isinstance(panel, dict):
        panel = {}
    host_name = endpoint.get("host")
    address = endpoint.get("address") or host_name
    # XP2P 0.3.x derives the outbound tag from --host and does not expose an
    # install-time --tag option. Keep the stable DNS identity here; address is
    # retained separately for modeled underlay routing.
    host = host_name or address
    protocol = panel.get("protocol") or network.get("protocol") or source.get("protocol") or "trojan"
    profile = endpoint.get("profile") or panel.get("profile") or ("trojan-tls" if protocol == "trojan" else "vless-tls-vision")
    xhttp = endpoint.get("xhttp")
    if profile == "vless-xhttp-tls":
        # XP2P installs XHTTP endpoints from a link and derives the outbound
        # tag from the link host, so a second endpoint on the same hub uses
        # the numeric address as link host; SNI and HTTP host stay on DNS.
        host = endpoint.get("link_host") or address
        if not isinstance(xhttp, dict):
            raise AnsibleFilterError(f"three_x_ui {network_id}: vless-xhttp-tls requires endpoint.xhttp")
    return {
        "tag": network.get("outbound_tag") or source.get("outbound_tag") or _endpoint_tag(host),
        "host": host,
        "address": address,
        "port": endpoint.get("port"),
        "server_name": endpoint.get("server_name") or endpoint.get("sni") or host_name,
        "sni": endpoint.get("sni") or endpoint.get("server_name") or host_name,
        "user": client.get("user") or client.get("email") or client.get("id") or client.get("host"),
        "password": client.get("password"),
        "mode": client.get("mode") or "proxy",
        "profile": profile,
        "protocol": protocol,
        "transport": "xhttp" if profile == "vless-xhttp-tls" else (endpoint.get("type") or "tcp"),
        "security": endpoint.get("security") or "tls",
        "xhttp": deepcopy(xhttp) if isinstance(xhttp, dict) else None,
        "source": f"three_x_ui:{network_id}",
        "state": client.get("state", "present"),
        "heartbeat_mode": endpoint.get("heartbeat_mode") or network.get("heartbeat_mode") or source.get("heartbeat_mode") or "auto",
        "allow_insecure": endpoint.get("allow_insecure", network.get("allow_insecure", source.get("allow_insecure", False))),
    }


def xp2p_client_endpoint_intents(model: dict[str, Any], node_id: str) -> list[dict[str, Any]]:
    """Build normalized desired xp2p client endpoints for one host."""
    model = _as_mapping(model, "architecture_model")
    networks = model.get("networks", {})
    if not isinstance(networks, dict):
        raise AnsibleFilterError("architecture_model.networks must be a mapping")

    intents = []
    for network_id, network in networks.items():
        if not isinstance(network, dict):
            continue
        network_type = network.get("type")
        if network_type == "xp2p":
            intent = _endpoint_intent_from_xp2p(str(network_id), network, node_id)
        elif network_type == "xray_overlay":
            intent = _endpoint_intent_from_xray_overlay(str(network_id), network, node_id)
        else:
            intent = None
        if intent is None:
            continue
        missing = [field for field in ("tag", "host", "port", "user", "protocol", "profile", "source", "state") if not intent.get(field)]
        if missing:
            raise AnsibleFilterError(
                f"XP2P endpoint intent {intent.get('source', network_id)!r} for {node_id!r} is missing {', '.join(missing)}"
            )
        intents.append(intent)

    return sorted(intents, key=lambda item: (str(item["source"]), str(item["tag"])))


def xp2p_client_endpoint_link(intent: Any) -> str:
    """Render a native XP2P VLESS XHTTP link from one normalized intent."""
    intent = _as_mapping(intent, "xp2p endpoint intent")
    if intent.get("profile") != "vless-xhttp-tls":
        raise AnsibleFilterError("XP2P endpoint link rendering currently supports only vless-xhttp-tls")
    xhttp = intent.get("xhttp")
    if not isinstance(xhttp, dict):
        raise AnsibleFilterError("vless-xhttp-tls endpoint intent requires xhttp settings")
    missing = [field for field in ("host", "port", "password", "server_name") if not intent.get(field)]
    if missing:
        raise AnsibleFilterError(f"XP2P endpoint intent is missing {', '.join(missing)}")

    query = {
        "encryption": "none",
        "security": "tls",
        "type": "xhttp",
        "sni": str(intent["server_name"]),
        "host": str(xhttp.get("host") or intent["server_name"]),
        "path": str(xhttp.get("path") or "/xp2p"),
        "mode": str(xhttp.get("mode") or "stream-one"),
        "alpn": "h2",
    }
    fragment = quote(str(intent.get("user") or intent.get("tag") or "xp2p"), safe="")
    credential = quote(str(intent["password"]), safe="")
    host = str(intent["host"])
    return f"vless://{credential}@{host}:{int(intent['port'])}?{urlencode(query)}#{fragment}"


def xp2p_client_endpoint_tags(intents: Any, state: str = "present") -> list[str]:
    if intents is None:
        return []
    if not isinstance(intents, list):
        raise AnsibleFilterError("xp2p endpoint intents must be a list")
    tags = []
    for intent in intents:
        if not isinstance(intent, dict):
            raise AnsibleFilterError("each xp2p endpoint intent must be a mapping")
        if intent.get("state", "present") == state and intent.get("tag"):
            tags.append(str(intent["tag"]))
    return sorted(set(tags))


def xp2p_client_endpoint_records(current_endpoint_output: Any) -> list[dict[str, Any]]:
    """Parse xp2p client list output into endpoint records."""
    current_text = str(current_endpoint_output or "")
    records: list[dict[str, Any]] = []

    for raw_record in re.findall(r"\{[^{}]*\}", current_text):
        record = {}
        for key, quoted_value, bare_value in re.findall(
            r'([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"([^"]*)"|([^,\s}]+))',
            raw_record,
        ):
            record[key] = quoted_value or bare_value
        tag = record.get("tag")
        if tag:
            records.append(
                {
                    "tag": tag,
                    "host": record.get("hostname") or record.get("host") or record.get("address"),
                    "port": record.get("port"),
                    "user": record.get("user"),
                    "server_name": record.get("server_name"),
                }
            )

    parsed_tags = {record["tag"] for record in records}
    for line in current_text.splitlines():
        columns = line.split()
        if len(columns) < 2:
            continue
        tag_index = next((index for index, column in enumerate(columns) if column.startswith("proxy-")), None)
        if tag_index is None:
            continue
        tag = columns[tag_index]
        if tag in parsed_tags:
            continue
        user = None
        if tag_index == 1 and len(columns) >= 5:
            user = columns[4]
        elif tag_index + 1 < len(columns):
            user = columns[tag_index + 1]
        records.append(
            {
                "tag": tag,
                "host": columns[0] if tag_index != 0 else None,
                "port": columns[3] if tag_index == 1 and len(columns) >= 4 else None,
                "user": user,
            }
        )

    return records


def xp2p_client_endpoint_apply_plan(intents: Any, current_endpoint_output: Any) -> dict[str, Any]:
    """Plan scoped xp2p client endpoint mutations from desired intents and list output."""
    if intents is None:
        intents = []
    if not isinstance(intents, list):
        raise AnsibleFilterError("xp2p endpoint intents must be a list")
    current_records = xp2p_client_endpoint_records(current_endpoint_output)
    current_tags = {str(record.get("tag")) for record in current_records if record.get("tag")}
    plan: dict[str, Any] = {
        "absent": [],
        "missing": [],
        "replacements": [],
        "implicit_replacements": [],
    }

    for intent in intents:
        if not isinstance(intent, dict):
            raise AnsibleFilterError("each xp2p endpoint intent must be a mapping")
        tag = str(intent.get("tag") or "")
        source = str(intent.get("source") or "")
        state = str(intent.get("state") or "present")
        user = str(intent.get("user") or "")
        if not tag:
            raise AnsibleFilterError("each xp2p endpoint intent must include tag")
        if state not in ("present", "absent"):
            raise AnsibleFilterError(f"unsupported xp2p endpoint state for {source} {tag}: {state}")

        tag_present = tag in current_tags
        if state == "absent":
            if tag_present:
                plan["absent"].append(intent)
            continue
        if tag_present and bool(intent.get("replace", False)):
            plan["replacements"].append(intent)
            continue

        identity_present = any(
            record.get("tag") == tag and str(record.get("user") or "") == user for record in current_records
        )
        if identity_present:
            continue
        if tag_present:
            if bool(intent.get("replace", False)):
                plan["replacements"].append(intent)
            else:
                plan["implicit_replacements"].append(f"{source} {tag}".strip())
        else:
            plan["missing"].append(intent)

    return plan


def _host_id(value: Any) -> str | None:
    if isinstance(value, str) and value:
        return value
    if isinstance(value, dict):
        host = value.get("host")
        if isinstance(host, str) and host:
            return host
        entity_id = _entity_id(value, "")
        if entity_id:
            return entity_id
    return None


def _derived_redirects(
    model: dict[str, Any],
    xp2p_network: dict[str, Any],
    node_id: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    source = xp2p_network.get("source", {})
    if not isinstance(source, dict):
        source = {}
    xp2p_id = str(xp2p_network.get("id") or source.get("id") or "")
    transport_ids = source.get("wireguard_transport_site_ids", [])
    if not isinstance(transport_ids, list):
        transport_ids = []

    clients = _network_peers(xp2p_network)
    endpoint_name = source.get("endpoint_name") or xp2p_network.get("endpoint_name") or xp2p_network.get("server")
    client_redirects = []
    server_redirects = []

    for transport_id in transport_ids:
        transport = _network(model, str(transport_id))
        if not isinstance(transport, dict) or transport.get("type") != "wireguard":
            continue
        preferred_transport = transport.get("preferred_transport")
        if not isinstance(preferred_transport, dict):
            preferred_transport = transport.get("source", {}).get("preferred_transport", {})
        if not isinstance(preferred_transport, dict):
            continue
        if preferred_transport.get("transport_id"):
            transport_catalog = model.get("transports", {})
            transport_definition = transport_catalog.get(preferred_transport["transport_id"])
            if isinstance(transport_definition, dict):
                preferred_transport = _deep_merge(
                    deepcopy(transport_definition),
                    {
                        key: value
                        for key, value in preferred_transport.items()
                        if key in {"routed_cidrs", "route", "failover"}
                    },
                )
        if preferred_transport.get("type") not in {"xp2p", "xp2p_xray"}:
            continue
        transport_endpoint = preferred_transport.get("endpoint", {})
        if not isinstance(transport_endpoint, dict):
            transport_endpoint = {}
        transport_matches = str(preferred_transport.get("star")) == xp2p_id
        transport_matches = transport_matches or str(preferred_transport.get("id")) in {
            xp2p_id,
            f"xp2p_{xp2p_id}",
        }
        transport_matches = transport_matches or transport_endpoint.get("host") in {
            source.get("endpoint_name"),
            source.get("endpoint_host"),
            xp2p_network.get("endpoint_name"),
            xp2p_network.get("endpoint_host"),
        }
        if not transport_matches:
            continue
        routed_cidrs = preferred_transport.get("routed_cidrs", [])
        if not isinstance(routed_cidrs, list):
            continue

        wg_hub = _host_id(transport.get("hub_host")) or _host_id(transport.get("hub"))
        if node_id is None or node_id != wg_hub:
            for cidr in routed_cidrs:
                client_redirects.append({"cidr": cidr, "no_routes": True})

        hub_client = None
        for peer_id, peer in clients.items():
            if not isinstance(peer, dict):
                continue
            if peer_id == wg_hub or peer.get("host") == wg_hub:
                hub_client = peer
                break
        if not hub_client:
            continue
        user = hub_client.get("user")
        if user and endpoint_name:
            for cidr in routed_cidrs:
                server_redirects.append(
                    {
                        "cidr": cidr,
                        "host": endpoint_name,
                        "tag": f"{_slug(user)}{_slug(endpoint_name)}.rev",
                    }
                )
    return client_redirects, server_redirects


def architecture_xp2p_view(
    model: dict[str, Any],
    network_id: str,
    node_id: str | None = None,
) -> dict[str, Any]:
    model = _as_mapping(model, "architecture_model")
    network = _network(model, network_id)
    if not isinstance(network, dict):
        raise AnsibleFilterError(f"XP2P network {network_id!r} is not defined")
    if network.get("type") != "xp2p":
        raise AnsibleFilterError(f"Network {network_id!r} must have type 'xp2p'")

    view = deepcopy(network)
    source = view.get("source", {})
    if not isinstance(source, dict):
        source = {}
    tunnel = _tunnel_contract(view)
    peers = _network_peers(view)
    node_data = model.get("nodes", {})
    if not isinstance(node_data, dict):
        node_data = {}

    for peer_id, peer in list(peers.items()):
        peer_model = peer if isinstance(peer, dict) else {"id": peer_id, "host": peer_id}
        host = peer_model.get("host", peer_id)
        if isinstance(host, str) and isinstance(node_data.get(host), dict):
            peer_model = _deep_merge(peer_model, node_data[host])
        peers[peer_id] = _deep_merge(peer_model, {"id": peer_id, "role": "client", "host": host})

    hub = view.get("hub")
    hub_member = {"role": "hub", "host": hub}
    if isinstance(hub, str) and isinstance(node_data.get(hub), dict):
        hub_member = _deep_merge(hub_member, node_data[hub])
    server_host = _server_host(source, hub)
    server_config = source.get("server", view.get("server", {}))
    if not isinstance(server_config, dict):
        server_config = {}
    server_member = {"role": "server", "host": server_host}
    if isinstance(server_host, str) and isinstance(node_data.get(server_host), dict):
        server_member = _deep_merge(server_member, node_data[server_host])

    derived_redirects, derived_server_redirects = _derived_redirects(model, view, node_id)
    managed_redirects = deepcopy(source.get("managed_redirects", view.get("managed_redirects", [])))
    managed_server_redirects = deepcopy(source.get("managed_server_redirects", view.get("managed_server_redirects", [])))
    if not isinstance(managed_redirects, list):
        managed_redirects = []
    if not isinstance(managed_server_redirects, list):
        managed_server_redirects = []
    managed_redirects.extend(derived_redirects)
    managed_server_redirects.extend(derived_server_redirects)

    source_hub = source.get("hub", {}) if isinstance(source.get("hub"), dict) else {}
    hub_management_cidr = _host_cidr(source_hub.get("management_address"), "XP2P hub.management_address")
    if node_id and not _is_hub(view, node_id):
        managed_redirects.append({
            "cidr": hub_management_cidr,
            "no_routes": False,
            "outbound_tag": view.get("outbound_tag") or source.get("outbound_tag"),
        })
    endpoint_name = source.get("endpoint_name") or view.get("endpoint_name")
    for peer_id, peer in peers.items():
        management_cidr = _host_cidr(peer.get("management_address"), f"XP2P client {peer_id}.management_address")
        user = peer.get("user") or peer_id
        reverse_tag = f"{_slug(user)}{_slug(endpoint_name)}.rev"
        for cidr in [management_cidr, *[item["cidr"] for item in _routed_prefixes(peer, peer_id)]]:
            managed_server_redirects.append({
                "cidr": cidr,
                "host": endpoint_name,
                "tag": reverse_tag,
            })

    view["hub_member"] = hub_member
    view["server_member"] = server_member
    view["server"] = server_host
    view["server_config"] = deepcopy(server_config)
    view["peers"] = peers
    view["clients"] = list(peers.values())
    # Connection-only users (phones, laptops) without tunnel identity.
    view["server_users"] = deepcopy(source.get("server_users", view.get("server_users", [])) or [])
    view["members"] = _deep_merge({str(hub): hub_member}, peers)
    view["managed_redirects"] = managed_redirects
    view["managed_server_redirects"] = managed_server_redirects
    view["tunnel"] = tunnel
    view["hub_management_cidr"] = hub_management_cidr
    view["hub_host"] = source.get("hub_host", hub)
    for field in (
        "endpoint_name",
        "endpoint_host",
        "endpoint_port",
        "outbound_tag",
        "server_name",
        "allow_insecure",
        "client_interface",
        "client_tun_address",
    ):
        if field in source and field not in view:
            view[field] = deepcopy(source[field])

    if node_id:
        member = _network_member(view, node_id)
        if member is not None:
            if _is_hub(view, node_id):
                member = _deep_merge(member, hub_member)
            if isinstance(node_data.get(node_id), dict):
                member = _deep_merge(member, node_data[node_id])
            if not _is_hub(view, node_id):
                member = _deep_merge(member, {"role": "client"})
        view["current_member"] = member
        view["is_hub"] = _is_hub(view, node_id)
        view["is_server"] = server_host == node_id
        if member is not None:
            view["current_host"] = member.get("host", node_id)
    return view
