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
