from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class ThreeXUIStarClient:
    host: str
    email: str
    password: str
    state: str = "present"


@dataclass(frozen=True)
class ThreeXUIStar:
    star_id: str
    hub_host: str
    inbound_id: int
    protocol: str
    clients: list[ThreeXUIStarClient]


def load_star_model(path: Path) -> ThreeXUIStar:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    star = data["three_x_ui_star"]
    panel = star["panel"]
    clients = [
        ThreeXUIStarClient(
            host=item["host"],
            email=item["email"],
            password=item.get("password", ""),
            state=item.get("state", "present"),
        )
        for item in star.get("clients", [])
    ]
    return ThreeXUIStar(
        star_id=star["id"],
        hub_host=star["hub_host"],
        inbound_id=int(panel["inbound_id"]),
        protocol=panel["protocol"],
        clients=clients,
    )


def star_summary(star: ThreeXUIStar) -> dict[str, Any]:
    return {
        "id": star.star_id,
        "hub_host": star.hub_host,
        "inbound_id": star.inbound_id,
        "protocol": star.protocol,
        "clients": [
            {
                "host": client.host,
                "email": client.email,
                "state": client.state,
                "has_password": bool(client.password and "CHANGE_ME" not in client.password),
            }
            for client in star.clients
        ],
    }
