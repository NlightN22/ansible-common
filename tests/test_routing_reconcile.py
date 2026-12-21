"""Regression tests for extra bypasses and legitimate transport failover."""

import importlib.util
from pathlib import Path
from copy import deepcopy

MODULE = Path(__file__).parents[1] / "plugins/filter/routing_reconcile.py"
spec = importlib.util.spec_from_file_location("routing_reconcile", MODULE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def fragment(tag="preferred"):
    return {"rules": [
        {"type": "field", "ip": ["192.0.2.1/32"], "outboundTag": "direct"},
        {"type": "field", "network": "tcp,udp", "outboundTag": tag},
    ]}


def test_extra_direct_address_is_removed_instead_of_accepted():
    actual = fragment()
    actual["rules"][0]["ip"].append("198.51.100.12/32")
    plan = module.xray_fragment_plan(fragment(), {"managed": actual, "runtime": actual}, ["preferred", "fallback"])
    assert plan["file_changed"] and plan["runtime_changed"]
    assert plan["desired"] == fragment()


def test_valid_fallback_does_not_cause_restart_or_force_failback():
    actual = fragment("fallback")
    runtime = deepcopy(actual)
    runtime["rules"].insert(0, {"ruleTag": "xp2p-endpoint", "ip": ["203.0.113.1"], "outboundTag": "direct"})
    plan = module.xray_fragment_plan(fragment(), {"managed": actual, "runtime": runtime}, ["preferred", "fallback"])
    assert not plan["file_changed"] and not plan["runtime_changed"]
    assert plan["desired"] == actual


def test_unowned_runtime_rule_before_managed_fragment_is_drift():
    runtime = fragment()
    runtime["rules"].insert(0, {"ip": ["198.51.100.12"], "outboundTag": "direct"})
    plan = module.xray_fragment_plan(fragment(), {"managed": fragment(), "runtime": runtime}, ["preferred"])
    assert not plan["file_changed"] and plan["runtime_changed"]


def test_rule_order_is_significant_but_destination_order_is_not():
    expected = fragment()
    expected["rules"][0]["ip"].append("192.0.2.2/32")
    actual = deepcopy(expected)
    actual["rules"][0]["ip"].reverse()
    plan = module.xray_fragment_plan(expected, {"managed": actual, "runtime": actual}, ["preferred"])
    assert not plan["file_changed"] and not plan["runtime_changed"]
    actual["rules"].reverse()
    assert module.xray_fragment_plan(expected, {"managed": actual, "runtime": actual}, ["preferred"])["file_changed"]


def multi_policy_fragment(ru="proxy-ex4", international="proxy-sw"):
    return {"rules": [
        {"ruleTag": "secure-policy-ru", "domain": ["geosite:category-ru"], "outboundTag": ru},
        {"ruleTag": "secure-policy-international", "network": "tcp,udp", "outboundTag": international},
    ]}


def test_multi_policy_reconcile_preserves_each_independent_selection():
    expected = multi_policy_fragment()
    actual = multi_policy_fragment(ru="proxy-dcpkt2", international="wan_direct")
    runtime = deepcopy(actual)
    runtime["rules"].insert(0, {"ruleTag": "xp2p-endpoint-ex4", "outboundTag": "wan_direct"})
    plan = module.xray_multi_policy_fragment_plan(
        expected,
        {"managed": actual, "runtime": runtime},
        {"ru": ["proxy-ex4", "proxy-dcpkt2", "wan_direct"], "international": ["proxy-sw", "wan_direct"]},
    )
    assert plan["desired"] == actual
    assert not plan["file_changed"]
    assert not plan["runtime_changed"]


def test_multi_policy_reconcile_does_not_apply_one_policy_selection_to_another():
    expected = multi_policy_fragment()
    actual = multi_policy_fragment(ru="proxy-dcpkt2", international="proxy-sw")
    plan = module.xray_multi_policy_fragment_plan(
        expected,
        {"managed": actual, "runtime": actual},
        {"ru": ["proxy-ex4", "proxy-dcpkt2", "wan_direct"], "international": ["proxy-sw", "wan_direct"]},
    )
    assert plan["desired"]["rules"][0]["outboundTag"] == "proxy-dcpkt2"
    assert plan["desired"]["rules"][1]["outboundTag"] == "proxy-sw"


def test_multi_policy_reconcile_preserves_one_selection_across_all_policy_rules():
    expected = multi_policy_fragment()
    expected["rules"].insert(1, {
        "ruleTag": "secure-policy-ru-match-2", "ip": ["geoip:ru"], "outboundTag": "proxy-ex4"
    })
    actual = deepcopy(expected)
    actual["rules"][0]["outboundTag"] = "proxy-dcpkt2"
    actual["rules"][1]["outboundTag"] = "proxy-dcpkt2"
    plan = module.xray_multi_policy_fragment_plan(
        expected,
        {"managed": actual, "runtime": actual},
        {"ru": ["proxy-ex4", "proxy-dcpkt2", "wan_direct"], "international": ["proxy-sw", "wan_direct"]},
    )
    assert [rule["outboundTag"] for rule in plan["desired"]["rules"][:2]] == ["proxy-dcpkt2", "proxy-dcpkt2"]
    assert not plan["file_changed"]
