import importlib.util
from pathlib import Path

import pytest
from ansible.errors import AnsibleFilterError


MODULE_PATH = Path(__file__).parents[1] / "plugins/filter/xp2p_policy.py"
SPEC = importlib.util.spec_from_file_location("xp2p_policy", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader
SPEC.loader.exec_module(MODULE)


TRANSPORTS = [
    {
        "id": "edge_a",
        "type": "xp2p_xray",
        "endpoint": {"address": "192.0.2.10"},
        "dataplane": {"outbound_tag": "proxy-edge-a"},
        "probes": [{"type": "socks_http", "url": "https://a.example.test/ip"}],
    },
    {
        "id": "edge_b",
        "type": "xp2p_xray",
        "endpoint": {"address": "198.51.100.20"},
        "dataplane": {"outbound_tag": "proxy-edge-b"},
        "probes": [{"type": "socks_http", "url": "https://b.example.test/ip"}],
    },
    {"id": "wan_direct", "type": "wan_direct"},
]


def model():
    return {
        "direct_cidrs": ["10.0.0.0/8"],
        "traffic_policies": [
            {
                "id": "ru",
                "candidates": ["edge_a", "edge_b", "wan_direct"],
                "match": {"domains": ["regexp:.*\\.ru$"], "ipv4_cidrs": ["203.0.113.0/24"]},
            },
            {"id": "ads", "action": "reject", "match": {"domains": ["ext:ads.dat:ads"]}},
        ],
        "final_transport": "wan_direct",
    }


def test_plan_renders_independent_policy_and_probe_rules():
    plan = MODULE.xp2p_policy_plan(model(), TRANSPORTS)
    rules = plan["routing_fragment"]["rules"]
    assert rules[0]["ruleTag"] == "secure-policy-underlay-direct"
    assert "192.0.2.10/32" in rules[0]["ip"]
    assert next(rule for rule in rules if rule["ruleTag"] == "secure-policy-ru")["outboundTag"] == "proxy-edge-a"
    assert next(rule for rule in rules if rule["ruleTag"] == "secure-policy-ads")["outboundTag"] == "blocked"
    assert next(rule for rule in rules if rule["ruleTag"] == "secure-probe-edge_b-1")["outboundTag"] == "proxy-edge-b"
    assert rules[-1]["outboundTag"] == "direct"
    assert plan["policy_candidates"]["ru"] == ["proxy-edge-a", "proxy-edge-b", "direct"]
    assert plan["outbounds_fragment"]["outbounds"][0]["protocol"] == "blackhole"
    assert plan["underlay_endpoints"] == [
        {"id": "edge_a", "address": "192.0.2.10"},
        {"id": "edge_b", "address": "198.51.100.20"},
    ]


def test_plan_requires_explicit_direct_terminal_fallback():
    value = model()
    value["traffic_policies"][0]["candidates"] = ["edge_a", "edge_b"]
    with pytest.raises(AnsibleFilterError, match="explicit direct fallback"):
        MODULE.xp2p_policy_plan(value, TRANSPORTS)


def test_plan_preserves_explicit_underlay_priority():
    transports = [dict(item) for item in TRANSPORTS]
    transports[0] = {**transports[0], "endpoint": {"address": "192.0.2.10", "underlay_priority": 97}}
    plan = MODULE.xp2p_policy_plan(model(), transports)
    assert plan["underlay_endpoints"][0]["priority"] == 97


def test_plan_rejects_unknown_transport():
    value = model()
    value["traffic_policies"][0]["candidates"] = ["missing", "wan_direct"]
    with pytest.raises(AnsibleFilterError, match="unknown transports"):
        MODULE.xp2p_policy_plan(value, TRANSPORTS)


def test_plan_rejects_duplicate_policy_ids():
    value = model()
    value["traffic_policies"].append(value["traffic_policies"][0].copy())
    with pytest.raises(AnsibleFilterError, match="invalid or duplicated"):
        MODULE.xp2p_policy_plan(value, TRANSPORTS)


def test_plan_accepts_xray_native_domain_and_ip_rule_tokens():
    value = model()
    value["traffic_policies"][0]["match"] = {
        "domains": ["domain:example.ru", "geosite:category-ru"],
        "ip_rules": ["geoip:ru", "192.0.2.0/24"],
    }
    plan = MODULE.xp2p_policy_plan(value, TRANSPORTS)
    rule = next(rule for rule in plan["routing_fragment"]["rules"] if rule["ruleTag"] == "secure-policy-ru")
    assert rule["domain"] == ["domain:example.ru", "geosite:category-ru"]
    assert rule["ip"] == ["geoip:ru", "192.0.2.0/24"]


def test_plan_renders_multiple_or_match_rules_for_one_policy():
    value = model()
    value["traffic_policies"][0].pop("match")
    value["traffic_policies"][0]["matches"] = [
        {"domains": ["domain:example.ru"]},
        {"ip_rules": ["geoip:ru"]},
    ]
    plan = MODULE.xp2p_policy_plan(value, TRANSPORTS)
    rules = [rule for rule in plan["routing_fragment"]["rules"] if rule["ruleTag"].startswith("secure-policy-ru")]
    assert rules == [
        {"type": "field", "ruleTag": "secure-policy-ru", "outboundTag": "proxy-edge-a", "domain": ["domain:example.ru"]},
        {"type": "field", "ruleTag": "secure-policy-ru-match-2", "outboundTag": "proxy-edge-a", "ip": ["geoip:ru"]},
    ]
