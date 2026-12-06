from __future__ import annotations

import importlib.util
from pathlib import Path


MODULE_PATH = Path(__file__).resolve().parents[1] / "plugins" / "module_utils" / "three_x_ui_xray.py"


def load_module():
    spec = importlib.util.spec_from_file_location("three_x_ui_xray", MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module from {MODULE_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_reconcile_adopts_single_loopback_socks_inbound() -> None:
    module = load_module()
    config = {
        "inbounds": [
            {
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {"auth": "noauth"},
                "tag": "manual-socks",
            }
        ],
        "routing": {"rules": [module.API_ROUTE]},
    }

    result = module.reconcile_xray_config(
        config,
        {
            "inbounds": [
                {
                    "listen": "127.0.0.1",
                    "port": 1080,
                    "protocol": "socks",
                    "settings": {"auth": "noauth", "udp": True},
                    "tag": "managed-local-socks",
                    "adopt_existing": True,
                }
            ]
        },
    )

    assert result["inbounds_updated"] == 1
    assert config["inbounds"] == [
        {
            "listen": "127.0.0.1",
            "port": 1080,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
            "tag": "managed-local-socks",
        }
    ]


def test_reconcile_is_idempotent_for_existing_inbound_and_route() -> None:
    module = load_module()
    route = {
        "type": "field",
        "outboundTag": "edge-a.rev",
        "ip": ["192.0.2.0/24"],
    }
    inbound = {
        "listen": "127.0.0.1",
        "port": 1080,
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": True},
        "tag": "managed-local-socks",
    }
    config = {
        "inbounds": [inbound.copy()],
        "reverse": {"portals": [{"tag": "edge-a.rev", "domain": "edge-a.rev"}]},
        "routing": {"rules": [module.API_ROUTE, route.copy()]},
    }

    result = module.reconcile_xray_config(
        config,
        {
            "inbounds": [inbound],
            "reverse_portals": [{"tag": "edge-a.rev", "domain": "edge-a.rev"}],
            "routes": [route],
        },
    )

    assert not any(result.values())


def test_reconcile_updates_outbound_mux_without_replacing_peer_settings() -> None:
    module = load_module()
    outbound = {
        "tag": "sw-out",
        "protocol": "trojan",
        "settings": {"servers": [{"address": "ex3.example.net", "port": 443, "password": "secret"}]},
        "streamSettings": {"security": "tls"},
    }
    config = {"outbounds": [outbound.copy()], "routing": {"rules": [module.API_ROUTE]}}
    spec = {"outbound_updates": [{"tag": "sw-out", "mux": {"enabled": True, "concurrency": 32}}]}

    result = module.reconcile_xray_config(config, spec)

    assert result["outbounds_updated"] == 1
    assert config["outbounds"][0] == {
        **outbound,
        "mux": {"enabled": True, "concurrency": 32},
    }
    assert module.reconcile_xray_config(config, spec)["outbounds_updated"] == 0


def test_reconcile_rejects_ambiguous_outbound_update() -> None:
    module = load_module()
    config = {
        "outbounds": [{"tag": "sw-out"}, {"tag": "sw-out"}],
        "routing": {"rules": [module.API_ROUTE]},
    }

    try:
        module.reconcile_xray_config(
            config,
            {"outbound_updates": [{"tag": "sw-out", "mux": {"enabled": True}}]},
        )
    except module.ThreeXUIError as exc:
        assert "exactly one" in str(exc)
    else:
        raise AssertionError("ambiguous outbound update should fail")
