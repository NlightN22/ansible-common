"""Compare collected OpenWrt state with the model-derived expected state."""

import hashlib
import json
import re
import shlex

DEFAULT_PRIVATE_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "127.0.0.0/8"]
DEFAULT_UDP_PORTS = ["1-52", "54-122", "124-65535"]
DENY_PREFIX = "internet_access_deny_wan_"


def content_hash(content):
    """Hash file content ignoring trailing newlines, like the collector does."""
    return hashlib.sha256(str(content).rstrip("\n").encode("utf-8")).hexdigest()


def _rule(options, lists=None):
    return {"type": "rule", "options": options, "lists": lists or {}}


def expected_intercept(intercept, wan_deny_routes, wan_interface):
    """Return the UCI sections and nft guard files owned by the interception role.

    Mirrors three_x_ui_openwrt_routing/tasks/intercept_apply.yml. Options toggled
    at runtime by transport failover (disabled, transition enabled) are omitted.
    """
    iface = str(intercept.get("interface", "xp2pc"))
    table = str(intercept.get("table", "100"))
    mark = str(intercept.get("fwmark", "0x66"))
    lan_if = str(intercept.get("lan_interface", "br-lan"))
    base = intercept.get("firewall_rule_section", "xp2pc_lan_intercept_mark")
    private_set = base + "_private"
    private = list(intercept.get("private_cidrs", DEFAULT_PRIVATE_CIDRS))
    private += list(intercept.get("local_destination_exclusions", []))
    uci = {
        "firewall." + iface: {"type": "zone", "options": {
            "name": iface, "input": "REJECT", "output": "ACCEPT", "forward": "REJECT", "network": iface}, "lists": {}},
        "firewall.lan_to_" + iface: {"type": "forwarding", "options": {"src": "lan", "dest": iface}, "lists": {}},
        "firewall." + private_set: {"type": "ipset", "options": {
            "name": private_set, "family": "ipv4", "enabled": "1"},
            "lists": {"match": ["dest_net"], "entry": [str(c) for c in private]}},
        "network." + intercept.get("rule_section", "xp2pc_lan_intercept"): _rule(
            {"mark": mark + "/0xffffffff", "lookup": table, "priority": "100"}),
        "network." + intercept.get("route_section", "xp2pc_lan_intercept_default"): {
            "type": "route", "options": {"interface": iface, "target": "0.0.0.0/0", "table": table}, "lists": {}},
    }
    exclusions = ["!%s" % s for s in intercept.get("source_exclusions", [])]
    if intercept.get("mode", "web") == "full":
        marks = [("_tcp", "XP2PC LAN intercept mark TCP full", "tcp", "")]
        for port in intercept.get("udp_mark_ports", DEFAULT_UDP_PORTS):
            suffix = re.sub(r"[^A-Za-z0-9_]", "_", str(port) + "\n")
            marks.append(("_udp_" + suffix, "XP2PC LAN intercept mark UDP %s" % port, "udp", str(port)))
    else:
        marks = [("_tcp", "XP2PC LAN intercept mark TCP 80 443", "tcp", "80 443"),
                 ("_udp", "XP2PC LAN intercept mark UDP 443", "udp", "443")]
    for suffix, name, proto, port in marks:
        options = {"name": name, "family": "ipv4", "src": "lan", "dest": "*", "proto": proto,
                   "ipset": "!%s dest" % private_set, "target": "MARK", "set_mark": mark, "enabled": "1"}
        if port:
            options["dest_port"] = port
        section = _rule(options, {"src_ip": exclusions} if exclusions else {})
        section["absent"] = ["extra"] + ([] if port else ["dest_port"]) + ([] if exclusions else ["src_ip"])
        uci["firewall." + base + suffix] = section

    egress, cidrs = [], []
    for route in wan_deny_routes:
        service = re.sub(r"[^A-Za-z0-9_]", "_", str(route["service"]))
        for cidr in route.get("ipv4_cidrs", []):
            suffix = re.sub(r"[^A-Za-z0-9_]", "_", str(cidr))
            section = _rule({"name": "Internet access deny WAN %s %s" % (service, cidr), "family": "ipv4",
                             "src": "lan", "dest": "wan", "dest_ip": str(cidr), "target": "REJECT", "enabled": "1"})
            section["absent"] = ["mark"]
            uci["firewall." + DENY_PREFIX + service + "_" + suffix] = section
            egress.append('iifname "%s" oifname "%s" ip daddr %s counter reject with icmpx type '
                          'admin-prohibited comment "lan-wan-deny-%s-%s"'
                          % (lan_if, wan_interface, cidr, service, suffix))
            cidrs.append(str(cidr))

    files = {}
    if egress:
        set_name = "openwrt_proxy_transition_destinations"
        directory = "/etc/three-x-ui-openwrt-routing/"
        uci["firewall." + set_name] = {"type": "ipset", "options": {
            "name": set_name, "family": "ipv4", "enabled": "1"},
            "lists": {"match": ["dest_net"], "entry": sorted(set(cidrs))}}
        for include, path, options in (
                ("internet_access_wan_egress_guard_early", directory + "wan-egress-guard.nft", {"enabled": "1"}),
                ("openwrt_proxy_transition_barrier_early", directory + "proxy-transition-guard.nft", {})):
            uci["firewall." + include] = {"type": "include", "lists": {}, "options": dict(
                options, type="nftables", path=path, position="chain-pre", chain="forward")}
        files[directory + "wan-egress-guard.nft"] = "\n".join(egress)
        files[directory + "proxy-transition-guard.nft"] = "\n".join([
            'iifname "%s" ip daddr @%s meta l4proto tcp counter reject with tcp reset comment '
            '"proxy-required-transition-barrier-tcp"' % (lan_if, set_name),
            'iifname "%s" ip daddr @%s counter reject comment "proxy-required-transition-barrier-other"'
            % (lan_if, set_name)])
    return {"uci": uci, "files": files}


def parse_collection(text):
    """Parse the collector output; refuse a truncated collection."""
    observed = {"files": {}, "services": {}, "uci": {}, "routing": None, "dns": []}
    mode = None
    complete = False
    for line in str(text).replace("\r", "").split("\n"):
        if line.startswith("@@"):
            mode = line[2:]
            complete = complete or mode == "end"
            continue
        if not line:
            continue
        if mode == "files":
            _, path, digest, perms = line.split(" ")
            observed["files"][path] = {"sha256": digest, "mode": perms}
        elif mode == "services":
            _, path, enabled, running = line.split(" ")
            observed["services"][path] = {"enabled": enabled == "1", "running": running == "1"}
        elif mode == "uci":
            key, _, raw = line.partition("=")
            parts = key.split(".")
            if len(parts) < 2:
                continue
            section = observed["uci"].setdefault(".".join(parts[:2]), {"type": None, "options": {}})
            values = shlex.split(raw)
            if len(parts) == 2:
                section["type"] = values[0] if values else ""
            else:
                section["options"][parts[2]] = values
        elif mode == "routing":
            observed["routing"] = json.loads(line)
        elif mode == "dns":
            observed["dns"].append(line)
    if not complete:
        raise ValueError("incomplete OpenWrt state collection")
    return observed


def compare(expected, observed):
    """Return named drift items; an empty list means the router matches."""
    drift = []
    for path, want in sorted(expected.get("files", {}).items()):
        have = observed["files"].get(path)
        if not have or have["sha256"] == "absent":
            drift.append("file missing: %s" % path)
        elif have["sha256"] != content_hash(want["content"]):
            drift.append("file content differs: %s" % path)
        elif want.get("mode") and have["mode"] != want["mode"]:
            drift.append("file mode differs: %s is %s, expected %s" % (path, have["mode"], want["mode"]))
    for path in sorted(expected.get("absent_files", [])):
        if observed["files"].get(path, {}).get("sha256", "absent") != "absent":
            drift.append("retired file present: %s" % path)
    for path in sorted(expected.get("services", [])):
        have = observed["services"].get(path, {})
        if not have.get("enabled"):
            drift.append("service not enabled: %s" % path)
        if not have.get("running"):
            drift.append("service not running: %s" % path)
    for name, want in sorted(expected.get("uci", {}).items()):
        have = observed["uci"].get(name)
        if not have or have["type"] != want["type"]:
            drift.append("uci section missing: %s" % name)
            continue
        for option, value in sorted(want.get("options", {}).items()):
            if " ".join(have["options"].get(option, [])) != str(value):
                drift.append("uci option differs: %s.%s" % (name, option))
        for option, values in sorted(want.get("lists", {}).items()):
            current = " ".join(have["options"].get(option, [])).split()
            if sorted(current) != sorted(values):
                drift.append("uci list differs: %s.%s" % (name, option))
        for option in want.get("absent", []):
            if option in have["options"]:
                drift.append("uci option must be absent: %s.%s" % (name, option))
    for name, have in sorted(observed["uci"].items()):
        if name.startswith("firewall." + DENY_PREFIX) and have["type"] == "rule" and name not in expected.get("uci", {}):
            drift.append("unexpected uci section: %s" % name)
    return drift


class FilterModule:
    def filters(self):
        return {
            "openwrt_drift_expected_intercept": expected_intercept,
            "openwrt_drift_parse": parse_collection,
            "openwrt_drift_compare": compare,
        }
