"""Translate a selected panel client into the existing XP2P endpoint contract."""

from copy import deepcopy
import json
from urllib.parse import quote, urlencode

from ansible.errors import AnsibleFilterError


def three_x_ui_client_endpoint(intent, star, inbounds, node_id, replace=False):
    try:
        clients = [client for client in star["clients"] if client["host"] == node_id]
        selected = [inbound for inbound in inbounds if int(inbound["id"]) == int(star["panel"]["inbound_id"])]
        if len(clients) != 1 or len(selected) != 1:
            raise AnsibleFilterError("Expected exactly one model client and one panel inbound")
        inbound = selected[0]
        if star["panel"]["protocol"] != "trojan" or inbound.get("protocol") != "trojan":
            raise AnsibleFilterError("The panel endpoint adapter currently supports Trojan only")
        if intent.get("source") != "three_x_ui:" + star["id"]:
            raise AnsibleFilterError("Endpoint intent belongs to a different panel model")
        settings = inbound["settings"]
        if isinstance(settings, str):
            settings = json.loads(settings)
        matches = [client for client in settings["clients"] if client.get("email") == clients[0]["email"]]
        if len(matches) != 1 or not matches[0].get("password"):
            raise AnsibleFilterError("Expected exactly one panel client with a credential")
        if not matches[0].get("enable", True):
            raise AnsibleFilterError("The selected panel client is disabled")
        endpoint = star["endpoint"]
        password = matches[0]["password"]
        host = endpoint["host"]
        port = int(endpoint["port"])
        if not host or not 1 <= port <= 65535 or not endpoint.get("sni"):
            raise AnsibleFilterError("Panel endpoint host, port, and SNI are required")
        query = urlencode({
            "type": endpoint.get("type", "tcp"), "security": endpoint.get("security", "tls"),
            "alpn": ",".join(endpoint.get("alpn", ["h2", "http/1.1"])), "sni": endpoint["sni"],
        })
        authority = "[" + host + "]" if ":" in host else host
        result = deepcopy(intent)
        result.update({
            "host": host, "port": port, "user": clients[0]["email"], "password": password,
            "sni": endpoint["sni"], "server_name": endpoint["sni"],
            "profile": "trojan-tls", "protocol": "trojan", "replace": bool(replace),
            "link": f"trojan://{quote(password, safe='')}@{authority}:{port}?{query}#{quote(clients[0]['email'], safe='')}",
        })
        return result
    except (KeyError, TypeError, ValueError):
        # Panel payloads include credentials for unrelated clients. Never echo them.
        raise AnsibleFilterError("Invalid panel client or endpoint model") from None


class FilterModule:
    def filters(self):
        return {"three_x_ui_client_endpoint": three_x_ui_client_endpoint}
