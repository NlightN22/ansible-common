import copy
import pathlib
import subprocess
import sys

import jinja2
import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins" / "filter"))

import openwrt_drift as drift  # noqa: E402

INTERCEPT = {"mode": "full", "udp_mark_ports": ["1-52"], "source_exclusions": ["10.0.0.5"]}
DENY = [{"service": "video.example", "ipv4_cidrs": ["203.0.113.0/24"]}]


def expect():
    """Wrap guard file content the way the playbook does."""
    expected = drift.expected_intercept(INTERCEPT, DENY, "eth0")
    expected["files"] = {path: {"content": text} for path, text in expected["files"].items()}
    return expected


def observed_from(expected):
    """Build the state of a router that matches the expectation exactly."""
    state = {"files": {}, "services": {}, "uci": {}}
    for path, item in expected["files"].items():
        state["files"][path] = {"sha256": drift.content_hash(item["content"]), "mode": "755"}
    for name, section in expected["uci"].items():
        options = {key: [value] for key, value in section["options"].items()}
        options.update(section["lists"])
        state["uci"][name] = {"type": section["type"], "options": options}
    return state


def test_matching_router_has_no_drift():
    expected = expect()
    assert drift.compare(expected, observed_from(expected)) == []


def test_each_difference_is_named():
    expected = expect()
    state = observed_from(expected)
    broken = copy.deepcopy(state)
    broken["uci"]["network.xp2pc_lan_intercept"]["options"]["lookup"] = ["254"]
    del broken["uci"]["firewall.lan_to_xp2pc"]
    broken["uci"]["firewall.internet_access_deny_wan_old"] = {"type": "rule", "options": {}}
    broken["files"]["/etc/three-x-ui-openwrt-routing/wan-egress-guard.nft"]["sha256"] = "absent"
    expected["services"] = ["/etc/init.d/demo"]
    expected["absent_files"] = ["/tmp/retired"]
    broken["files"]["/tmp/retired"] = {"sha256": "abc", "mode": "644"}
    assert drift.compare(expected, broken) == [
        "file missing: /etc/three-x-ui-openwrt-routing/wan-egress-guard.nft",
        "retired file present: /tmp/retired",
        "service not enabled: /etc/init.d/demo",
        "service not running: /etc/init.d/demo",
        "uci section missing: firewall.lan_to_xp2pc",
        "uci option differs: network.xp2pc_lan_intercept.lookup",
        "unexpected uci section: firewall.internet_access_deny_wan_old",
    ]


def test_runtime_toggles_are_not_drift():
    expected = expect()
    state = observed_from(expected)
    state["uci"]["network.xp2pc_lan_intercept"]["options"]["disabled"] = ["1"]
    state["uci"]["firewall.openwrt_proxy_transition_barrier_early"]["options"]["enabled"] = ["1"]
    assert drift.compare(expected, state) == []


def test_truncated_collection_is_refused():
    with pytest.raises(ValueError):
        drift.parse_collection("@@files\nF /a absent 0\n")


def test_collector_output_round_trips(tmp_path):
    script = tmp_path / "script"
    script.write_text("#!/bin/sh\necho hi\n\n")
    script.chmod(0o755)
    template = jinja2.Environment(undefined=jinja2.StrictUndefined)
    template.filters["quote"] = lambda value: "'%s'" % value
    body = template.from_string((ROOT / "scripts/openwrt/drift-collect.sh.j2").read_text()).render(
        openwrt_drift_paths=[str(script), str(tmp_path / "none")], openwrt_drift_services=[],
        openwrt_drift_network_sections=[], openwrt_drift_routing_dir=str(tmp_path))
    out = subprocess.run(["sh", "-c", body], capture_output=True, text=True, check=True).stdout
    observed = drift.parse_collection(out)
    assert observed["files"][str(script)] == {
        "sha256": drift.content_hash("#!/bin/sh\necho hi"), "mode": "755"}
    assert observed["files"][str(tmp_path / "none")]["sha256"] == "absent"
