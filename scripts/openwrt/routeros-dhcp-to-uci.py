#!/usr/bin/env python3
"""Convert a RouterOS DHCP export into an OpenWrt UCI batch."""

from __future__ import annotations

import argparse
import ipaddress
import re
import shlex
from pathlib import Path


LEASE_PREFIX = "/ip dhcp-server lease add "
NETWORK_PREFIX = "/ip dhcp-server network add "
POOL_PREFIX = "/ip pool add "


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("export", type=Path)
    parser.add_argument("--interface", default="lan")
    parser.add_argument("--network", required=True)
    parser.add_argument("--pool-name", required=True)
    parser.add_argument("--domain", required=True)
    parser.add_argument("--gateway", required=True)
    parser.add_argument("--dns", required=True, help="Comma-separated DNS servers")
    parser.add_argument("--ntp", required=True)
    parser.add_argument("--unifi-option-43", default="")
    parser.add_argument("--lease-time", default="10m")
    parser.add_argument("--include-disabled", action="store_true")
    parser.add_argument("--lan-ignore", choices=["0", "1"], default="0")
    parser.add_argument("--format", choices=["batch", "config"], default="batch")
    return parser.parse_args()


def parse_routeros_args(line: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for part in shlex.split(line.strip()):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        values[key] = value
    return values


def uci_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def section_id(prefix: str, value: str) -> str:
    return prefix + re.sub(r"[^A-Za-z0-9_]", "_", value).lower().strip("_")


def host_name(lease: dict[str, str], ip: str) -> str:
    source = lease.get("comment") or lease.get("host-name") or f"host-{ip}"
    source = source.encode("ascii", errors="ignore").decode("ascii")
    source = re.sub(r"[^A-Za-z0-9-]+", "-", source).strip("-").lower()
    return source[:50] or f"host-{ip.replace('.', '-')}"


def config_option(name: str, value: str) -> str:
    return f"\toption {name} {uci_quote(value)}"


def config_list(name: str, value: str) -> str:
    return f"\tlist {name} {uci_quote(value)}"


def pool_start_limit(network: str, range_value: str) -> tuple[int, int]:
    net = ipaddress.ip_network(network, strict=False)
    first_s, last_s = range_value.split("-", 1)
    first = ipaddress.ip_address(first_s)
    last = ipaddress.ip_address(last_s)
    if first not in net or last not in net:
        raise ValueError(f"Pool range {range_value} is outside {network}")
    return int(first) - int(net.network_address), int(last) - int(first) + 1


def main() -> int:
    args = parse_args()
    lines = args.export.read_text(encoding="utf-8", errors="replace").splitlines()

    pools: dict[str, str] = {}
    leases: list[dict[str, str]] = []
    seen_leases: set[tuple[str, str, str]] = set()
    for line in lines:
        if line.startswith(POOL_PREFIX):
            data = parse_routeros_args(line[len(POOL_PREFIX) :])
            if "name" in data and "ranges" in data:
                pools[data["name"]] = data["ranges"]
        elif line.startswith(LEASE_PREFIX):
            data = parse_routeros_args(line[len(LEASE_PREFIX) :])
            if not args.include_disabled and data.get("disabled") == "yes":
                continue
            key = (data.get("address", ""), data.get("mac-address", ""), data.get("client-id", ""))
            if key in seen_leases:
                continue
            seen_leases.add(key)
            if data.get("address") and data.get("mac-address"):
                leases.append(data)

    if args.pool_name not in pools:
        raise SystemExit(f"Pool {args.pool_name!r} was not found in RouterOS export")

    start, limit = pool_start_limit(args.network, pools[args.pool_name])
    dns_servers = [item.strip() for item in args.dns.split(",") if item.strip()]

    if args.format == "config":
        print("config dnsmasq")
        for name, value in [
            ("domainneeded", "1"),
            ("localise_queries", "1"),
            ("rebind_protection", "0"),
            ("local", f"/{args.domain}/"),
            ("domain", args.domain),
            ("expandhosts", "1"),
            ("cachesize", "1000"),
            ("authoritative", "1"),
            ("readethers", "1"),
            ("leasefile", "/tmp/dhcp.leases"),
            ("resolvfile", "/tmp/resolv.conf.d/resolv.conf.auto"),
            ("localservice", "1"),
            ("ednspacket_max", "1232"),
        ]:
            print(config_option(name, value))
        print(config_list("server", f"/{args.domain}/{dns_servers[0]}"))
        if len(dns_servers) > 1:
            print(config_list("server", f"/{args.domain}/{dns_servers[1]}"))
        print()
        print("config dhcp 'lan'")
        for name, value in [
            ("interface", args.interface),
            ("start", str(start)),
            ("limit", str(limit)),
            ("leasetime", args.lease_time),
            ("ignore", args.lan_ignore),
            ("dynamicdhcp", "0" if args.lan_ignore == "1" else "1"),
        ]:
            print(config_option(name, value))
        for option in [
            "3," + args.gateway,
            "6," + ",".join(dns_servers),
            "15," + args.domain,
            "42," + args.ntp,
        ]:
            print(config_list("dhcp_option", option))
        if args.unifi_option_43:
            print(config_list("dhcp_option", "43," + args.unifi_option_43))
        print()
        print("config dhcp 'wan'")
        print(config_option("interface", "wan"))
        print(config_option("ignore", "1"))
        print(config_option("start", "100"))
        print(config_option("limit", "150"))
        print(config_option("leasetime", "12h"))
        print(config_option("dynamicdhcp", "0"))
        for lease in sorted(leases, key=lambda item: ipaddress.ip_address(item["address"])):
            print()
            print(f"config host '{section_id('host_', lease['address'])}'")
            print(config_option("mac", lease["mac-address"].lower()))
            print(config_option("ip", lease["address"]))
            print(config_option("name", host_name(lease, lease["address"])))
        return 0

    print("set dhcp.@dnsmasq[0].domainneeded='1'")
    print("set dhcp.@dnsmasq[0].localise_queries='1'")
    print("set dhcp.@dnsmasq[0].rebind_protection='0'")
    print(f"set dhcp.@dnsmasq[0].domain={uci_quote(args.domain)}")
    print("set dhcp.@dnsmasq[0].authoritative='1'")
    print("delete dhcp.lan.dhcp_option")
    print(f"set dhcp.lan.interface={uci_quote(args.interface)}")
    print(f"set dhcp.lan.start={uci_quote(str(start))}")
    print(f"set dhcp.lan.limit={uci_quote(str(limit))}")
    print(f"set dhcp.lan.leasetime={uci_quote(args.lease_time)}")
    print(f"set dhcp.lan.ignore={uci_quote(args.lan_ignore)}")
    print(f"set dhcp.lan.dynamicdhcp={uci_quote('0' if args.lan_ignore == '1' else '1')}")
    print(f"add_list dhcp.lan.dhcp_option={uci_quote('3,' + args.gateway)}")
    print(f"add_list dhcp.lan.dhcp_option={uci_quote('6,' + ','.join(dns_servers))}")
    print(f"add_list dhcp.lan.dhcp_option={uci_quote('15,' + args.domain)}")
    print(f"add_list dhcp.lan.dhcp_option={uci_quote('42,' + args.ntp)}")
    if args.unifi_option_43:
        print(f"add_list dhcp.lan.dhcp_option={uci_quote('43,' + args.unifi_option_43)}")

    for lease in sorted(leases, key=lambda item: ipaddress.ip_address(item["address"])):
        sid = section_id("host_", lease["address"])
        print(f"delete dhcp.{sid}")
        print(f"set dhcp.{sid}=host")
        print(f"set dhcp.{sid}.mac={uci_quote(lease['mac-address'].lower())}")
        print(f"set dhcp.{sid}.ip={uci_quote(lease['address'])}")
        print(f"set dhcp.{sid}.name={uci_quote(host_name(lease, lease['address']))}")

    print("commit dhcp")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
