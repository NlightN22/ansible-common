from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from three_x_ui.xray import apply_xray_state  # noqa: E402


def base() -> dict:
    return {
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "a"}, {"tag": "b"}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]},
    }


def spec_balancer() -> dict:
    return {"tag": "ru-out", "selector": ["a"], "fallbackTag": "b", "strategy": {"type": "leastPing"}}


def test_balancer_rule_and_observatory_are_idempotent() -> None:
    config = base()
    route = {"type": "field", "ip": ["geoip:ru"], "balancerTag": "ru-out"}
    observatory = {"subjectSelector": ["a"], "probeUrl": "https://example.test/", "probeInterval": "30s"}
    first = apply_xray_state(config, routes=[route], balancers=[spec_balancer()], observatory=observatory)
    assert first["balancers_updated"] == 1 and first["observatory_updated"] == 1 and first["routes_added"] == 1
    second = apply_xray_state(config, routes=[route], balancers=[spec_balancer()], observatory=observatory)
    assert not any(second.values())


def test_balancer_and_outbound_rules_with_same_match_are_distinct() -> None:
    config = base()
    apply_xray_state(config, balancers=[spec_balancer()],
                     routes=[{"ip": ["10.0.0.0/8"], "outboundTag": "direct"},
                             {"ip": ["10.0.0.0/8"], "balancerTag": "ru-out"}])
    targets = [r.get("outboundTag") or r.get("balancerTag") for r in config["routing"]["rules"]]
    assert "direct" in targets and "ru-out" in targets


def test_unknown_balancer_and_fallback_are_rejected() -> None:
    with pytest.raises(ValueError):
        apply_xray_state(base(), routes=[{"ip": ["geoip:ru"], "balancerTag": "missing"}])
    with pytest.raises(ValueError):
        apply_xray_state(base(), balancers=[{"tag": "x", "selector": ["a"], "fallbackTag": "nope"}])


def test_balancer_absent_deletes() -> None:
    config = base()
    apply_xray_state(config, balancers=[spec_balancer()])
    result = apply_xray_state(config, balancers=[{"tag": "ru-out", "state": "absent"}])
    assert result["balancers_deleted"] == 1 and config["routing"]["balancers"] == []
