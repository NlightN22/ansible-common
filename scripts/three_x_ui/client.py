from __future__ import annotations

import json
import secrets
import string
import time
from dataclasses import dataclass
from typing import Any

import requests
import urllib3


class ThreeXUIError(RuntimeError):
    """Raised when the 3x-ui panel API returns an unexpected result."""


@dataclass(frozen=True)
class ThreeXUIClientConfig:
    panel_url: str
    username: str
    password: str
    verify_tls: bool = False
    timeout: int = 10
    use_env_proxy: bool = False


class ThreeXUIClient:
    def __init__(self, config: ThreeXUIClientConfig) -> None:
        self.config = config
        self.session = requests.Session()
        self.session.trust_env = config.use_env_proxy
        if not config.verify_tls:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        self._csrf_token: str | None = None

    def login(self) -> None:
        try:
            response = self.session.post(
                f"{self.config.panel_url.rstrip('/')}/login",
                data={
                    "username": self.config.username,
                    "password": self.config.password,
                },
                verify=self.config.verify_tls,
                timeout=self.config.timeout,
            )
        except requests.RequestException as exc:
            raise ThreeXUIError(f"3x-ui API request failed during login: {exc}") from exc
        data = self._json_response(response, "login")
        if not data.get("success"):
            raise ThreeXUIError(f"3x-ui login failed: {data.get('msg', 'unknown error')}")

    def get_inbounds(self) -> list[dict[str, Any]]:
        data = self._request_json("GET", "/panel/api/inbounds/list")
        if not data.get("success"):
            raise ThreeXUIError(f"failed to get inbounds: {data.get('msg', 'unknown error')}")
        return data.get("obj") or []

    def get_inbound(self, inbound_id: int) -> dict[str, Any]:
        for inbound in self.get_inbounds():
            if int(inbound.get("id", 0)) == inbound_id:
                return inbound
        raise ThreeXUIError(f"inbound {inbound_id} was not found")

    def get_clients(self, inbound_id: int) -> list[dict[str, Any]]:
        inbound = self.get_inbound(inbound_id)
        settings = json.loads(inbound.get("settings") or "{}")
        return settings.get("clients") or []

    def get_client_stats(self, inbound_id: int) -> list[dict[str, Any]]:
        inbound = self.get_inbound(inbound_id)
        return inbound.get("clientStats") or []

    def get_inbound_fallbacks(self, inbound_id: int) -> list[dict[str, Any]]:
        settings = self.get_inbound_settings(inbound_id)
        return settings.get("fallbacks") or []

    def get_inbound_settings(self, inbound_id: int) -> dict[str, Any]:
        inbound = self.get_inbound(inbound_id)
        return json.loads(inbound.get("settings") or "{}")

    def get_csrf_token(self) -> str:
        if self._csrf_token is not None:
            return self._csrf_token
        try:
            response = self.session.get(
                f"{self.config.panel_url.rstrip('/')}/panel/csrf-token",
                verify=self.config.verify_tls,
                timeout=self.config.timeout,
            )
            if response.status_code == 404:
                self._csrf_token = ""
                return self._csrf_token
        except requests.RequestException as exc:
            raise ThreeXUIError(f"3x-ui API request failed during CSRF token lookup: {exc}") from exc

        data = self._json_response(response, "/panel/csrf-token")
        token = data.get("obj")
        if not token:
            raise ThreeXUIError("failed to get 3x-ui CSRF token")
        self._csrf_token = str(token)
        return self._csrf_token

    def get_xray_config(self) -> dict[str, Any]:
        data = self._request_json("POST", "/panel/xray/", csrf=True)
        if not data.get("success"):
            raise ThreeXUIError(f"failed to get xray config: {data.get('msg', 'unknown error')}")
        try:
            panel_config = json.loads(data.get("obj") or "{}")
            xray_config = panel_config.get("xraySetting")
            if isinstance(xray_config, str):
                return json.loads(xray_config)
            if isinstance(xray_config, dict):
                return xray_config
        except ValueError as exc:
            raise ThreeXUIError("3x-ui API returned invalid xray config JSON") from exc
        raise ThreeXUIError("3x-ui API response does not contain xraySetting")

    def save_xray_config(self, config: dict[str, Any], restart: bool = True) -> None:
        data = self._request_json(
            "POST",
            "/panel/xray/update",
            form_body={
                "xraySetting": json.dumps(config, ensure_ascii=False, separators=(",", ":")),
                "outboundTestUrl": "https://www.google.com/generate_204",
            },
            csrf=True,
        )
        if not data.get("success"):
            raise ThreeXUIError(f"failed to save xray config: {data.get('msg', 'unknown error')}")
        if restart:
            self.restart_xray_service()

    def restart_xray_service(self) -> None:
        data = self._request_json("POST", "/panel/api/server/restartXrayService", csrf=True)
        if not data.get("success"):
            raise ThreeXUIError(f"failed to restart xray service: {data.get('msg', 'unknown error')}")

    def get_server_status(self) -> dict[str, Any]:
        data = self._request_json("GET", "/panel/api/server/status", csrf=True)
        if not data.get("success"):
            raise ThreeXUIError(f"failed to get server status: {data.get('msg', 'unknown error')}")
        return data.get("obj") or {}

    def update_inbound(self, inbound: dict[str, Any]) -> None:
        inbound_id = int(inbound.get("id", 0))
        if inbound_id <= 0:
            raise ThreeXUIError("cannot update inbound without a valid id")

        payload = dict(inbound)
        payload.pop("clientStats", None)
        for key in ("settings", "streamSettings", "sniffing"):
            if isinstance(payload.get(key), (dict, list)):
                payload[key] = json.dumps(payload[key], ensure_ascii=False, separators=(",", ":"))

        data = self._request_json("POST", f"/panel/api/inbounds/update/{inbound_id}", json_body=payload)
        if not data.get("success"):
            raise ThreeXUIError(f"failed to update inbound {inbound_id}: {data.get('msg', 'unknown error')}")

    def set_inbound_fallback_dest(
        self,
        inbound_id: int,
        old_dest: str,
        new_dest: str,
    ) -> int:
        inbound = self.get_inbound(inbound_id)
        settings = json.loads(inbound.get("settings") or "{}")
        changed = 0
        for fallback in settings.get("fallbacks", []):
            if fallback.get("dest") == old_dest:
                fallback["dest"] = new_dest
                changed += 1
        if changed:
            inbound["settings"] = json.dumps(settings, ensure_ascii=False, indent=2)
            self.update_inbound(inbound)
        return changed

    def find_client(self, inbound_id: int, email: str) -> dict[str, Any] | None:
        for client in self.get_clients(inbound_id):
            if client.get("email") == email:
                return client
        return None

    def add_trojan_client(
        self,
        inbound_id: int,
        email: str,
        password: str,
        sub_id: str | None = None,
        comment: str = "managed by infra-ansible",
        total_gb: int = 0,
        expiry_time: int = 0,
        limit_ip: int = 0,
    ) -> None:
        now_ms = int(time.time()) * 1000
        payload = {
            "id": inbound_id,
            "settings": json.dumps(
                {
                    "clients": [
                        {
                            "email": email,
                            "enable": True,
                            "expiryTime": expiry_time,
                            "limitIp": limit_ip,
                            "totalGB": total_gb,
                            "password": password,
                            "subId": sub_id or generate_sub_id(),
                            "tgId": "",
                            "reset": 0,
                            "comment": comment,
                            "created_at": now_ms,
                            "updated_at": now_ms,
                        }
                    ]
                },
                separators=(",", ":"),
            ),
        }
        data = self._request_json("POST", "/panel/api/inbounds/addClient", json_body=payload)
        if not data.get("success"):
            raise ThreeXUIError(f"failed to add client {email}: {data.get('msg', 'unknown error')}")

    def add_vless_client(
        self,
        inbound_id: int,
        email: str,
        client_id: str,
        flow: str = "",
        comment: str = "managed by infra-ansible",
    ) -> None:
        now_ms = int(time.time()) * 1000
        client = {
            "id": client_id,
            "flow": flow,
            "email": email,
            "enable": True,
            "expiryTime": 0,
            "limitIp": 0,
            "totalGB": 0,
            "subId": generate_sub_id(),
            "tgId": "",
            "reset": 0,
            "comment": comment,
            "created_at": now_ms,
            "updated_at": now_ms,
        }
        payload = {"id": inbound_id, "settings": json.dumps({"clients": [client]}, separators=(",", ":"))}
        data = self._request_json("POST", "/panel/api/inbounds/addClient", json_body=payload)
        if not data.get("success"):
            raise ThreeXUIError(f"failed to add client {email}: {data.get('msg', 'unknown error')}")

    def update_client_comment(self, inbound_id: int, email: str, comment: str) -> bool:
        inbound = self.get_inbound(inbound_id)
        client = self.find_client(inbound_id, email)
        if client is None:
            return False

        updated_client = dict(client)
        updated_client["comment"] = comment
        updated_client["updated_at"] = int(time.time()) * 1000
        client_id = client_delete_id(inbound.get("protocol", ""), client)
        payload = {
            "id": inbound_id,
            "settings": json.dumps({"clients": [updated_client]}, separators=(",", ":")),
        }
        data = self._request_json(
            "POST",
            f"/panel/api/inbounds/updateClient/{client_id}",
            json_body=payload,
        )
        if not data.get("success"):
            raise ThreeXUIError(f"failed to update client {email}: {data.get('msg', 'unknown error')}")
        return True

    def delete_client(self, inbound_id: int, email: str) -> bool:
        inbound = self.get_inbound(inbound_id)
        client = self.find_client(inbound_id, email)
        if client is None:
            return False

        delete_id = client_delete_id(inbound.get("protocol", ""), client)
        data = self._request_json("POST", f"/panel/api/inbounds/{inbound_id}/delClient/{delete_id}")
        if not data.get("success"):
            raise ThreeXUIError(f"failed to delete client {email}: {data.get('msg', 'unknown error')}")
        return True

    def _request_json(
        self,
        method: str,
        path: str,
        json_body: dict[str, Any] | None = None,
        form_body: dict[str, Any] | None = None,
        csrf: bool = False,
    ) -> dict[str, Any]:
        csrf_token = self.get_csrf_token() if csrf else ""
        headers = {"X-CSRF-Token": csrf_token} if csrf_token else None
        response = self.session.request(
            method,
            f"{self.config.panel_url.rstrip('/')}{path}",
            json=json_body,
            data=form_body,
            headers=headers,
            verify=self.config.verify_tls,
            timeout=self.config.timeout,
        )
        return self._json_response(response, path)

    @staticmethod
    def _json_response(response: requests.Response, operation: str) -> dict[str, Any]:
        try:
            response.raise_for_status()
            return response.json()
        except requests.RequestException as exc:
            raise ThreeXUIError(f"3x-ui API request failed during {operation}: {exc}") from exc
        except ValueError as exc:
            raise ThreeXUIError(f"3x-ui API returned non-JSON response during {operation}") from exc


def client_delete_id(protocol: str, client: dict[str, Any]) -> str:
    if protocol == "trojan":
        return required_client_field(client, "password")
    if protocol in {"vless", "vmess"}:
        return required_client_field(client, "id")
    if protocol == "shadowsocks":
        return required_client_field(client, "email")
    raise ThreeXUIError(f"unsupported inbound protocol for delete: {protocol}")


def required_client_field(client: dict[str, Any], field: str) -> str:
    value = client.get(field)
    if not value:
        raise ThreeXUIError(f"client {client.get('email', '<unknown>')} has no {field}")
    return str(value)


def generate_password(length: int = 18) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def generate_sub_id(length: int = 16) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))
