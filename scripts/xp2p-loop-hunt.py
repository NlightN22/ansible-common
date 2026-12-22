#!/usr/bin/env python3
"""Watch xp2p/xray stack trends and rank likely loop sources.

This helper samples a list of OpenWrt hosts over time and reports:
- xray PID
- FD count
- ESTABLISHED count
- whether the xp2p client service is running
- routing snapshots and route/rule excerpts

It is intentionally lightweight and expects the caller to provide
reachable management addresses for the hosts.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import subprocess
import time
from collections import Counter, defaultdict
from typing import Dict, Iterable, List, Tuple


@dataclasses.dataclass
class Sample:
    ts: float
    pid: str
    fd: int
    estab: int
    local_match: int
    extra_match: int
    running: bool


def run(cmd: List[str], timeout: int = 10) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)


def ssh_probe(user: str, host: str, key: str, extra: str, timeout: int = 20) -> Tuple[int, str]:
    cmd = [
        "ssh",
        "-i",
        key,
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=8",
        f"{user}@{host}",
        extra,
    ]
    cp = run(cmd, timeout=timeout)
    if cp.returncode != 0:
        return cp.returncode, (cp.stdout + cp.stderr).strip()
    return 0, cp.stdout.strip()


def probe_host(user: str, host: str, key: str, local_regex: str, extra_regex: str) -> Dict[str, str]:
    remote = r'''
local_regex='__LOCAL_REGEX__'
extra_regex='__EXTRA_REGEX__'
pid=$(pidof xray 2>/dev/null | awk '{print $1}')
fd=0
if [ -n "$pid" ] && [ -d "/proc/$pid/fd" ]; then
  fd=$(ls "/proc/$pid/fd" 2>/dev/null | wc -l)
fi
tcp_dump=''
if command -v netstat >/dev/null 2>&1; then
  tcp_dump="$(netstat -tan 2>/dev/null || true)"
elif command -v ss >/dev/null 2>&1; then
  tcp_dump="$(ss -tan 2>/dev/null || true)"
else
  tcp_dump="$(awk 'NR>1 {print}' /proc/net/tcp /proc/net/tcp6 2>/dev/null || true)"
fi
estab=0
estab=$(printf '%s\n' "$tcp_dump" | awk '/ESTABLISHED|ESTAB/ || $4=="01" {c++} END {print c+0}')
local_match=$(printf '%s\n' "$tcp_dump" | grep -Ec "$local_regex" 2>/dev/null || true)
extra_match=$(printf '%s\n' "$tcp_dump" | grep -Ec "$extra_regex" 2>/dev/null || true)
top_remote=$(
  printf '%s\n' "$tcp_dump" |
    awk '
      /ESTABLISHED|ESTAB/ {
        if ($1 ~ /^tcp/ && NF >= 5) {
          print $5
        } else if (NF >= 5) {
          print $5
        }
      }
    ' |
    grep -v '^$' |
    sort |
    uniq -c |
    sort -nr |
    head -10
)
running=0
if /etc/init.d/xp2p-client running >/dev/null 2>&1; then
  running=1
fi
route_dump="$(ip route show 2>/dev/null || true)"
rule_dump="$(ip rule show 2>/dev/null || true)"
uci_dump="$(uci show network 2>/dev/null | grep -E 'route|rule|wireguard|xp2p' || true)"
echo "pid=$pid fd=$fd estab=$estab local_match=$local_match extra_match=$extra_match running=$running"
printf 'top_remote<<EOF\n%s\nEOF\n' "$top_remote"
printf 'routes<<EOF\n%s\nEOF\n' "$route_dump"
printf 'rules<<EOF\n%s\nEOF\n' "$rule_dump"
printf 'uci<<EOF\n%s\nEOF\n' "$uci_dump"
'''
    remote = remote.replace("__LOCAL_REGEX__", local_regex.replace("'", "'\"'\"'"))
    remote = remote.replace("__EXTRA_REGEX__", extra_regex.replace("'", "'\"'\"'"))
    rc, out = ssh_probe(user, host, key, remote)
    if rc != 0:
        return {"error": out}
    parsed: Dict[str, str] = {}
    current_key = None
    buffer: List[str] = []
    for line in out.splitlines():
        if line.endswith("<<EOF"):
            current_key = line.split("<<EOF", 1)[0]
            buffer = []
            continue
        if line == "EOF" and current_key:
            parsed[current_key] = "\n".join(buffer).strip()
            current_key = None
            buffer = []
            continue
        if current_key:
            buffer.append(line)
            continue
        for item in line.split():
            if "=" in item:
                k, v = item.split("=", 1)
                parsed[k] = v
    return parsed


def parse_hosts(hosts_file: str | None, hosts: Iterable[str]) -> List[Tuple[str, str]]:
    host_map: List[Tuple[str, str]] = []
    source_items: List[str] = []
    if hosts_file:
        with open(hosts_file, "r", encoding="utf-8") as fh:
            source_items.extend(line.strip() for line in fh if line.strip() and not line.lstrip().startswith("#"))
    source_items.extend(hosts)

    for item in source_items:
        if "=" in item:
            name, addr = item.split("=", 1)
        else:
            name, addr = item, item
        host_map.append((name, addr))
    return host_map


def ranked_scores(history: Dict[str, List[Sample]]) -> List[Tuple[int, str, int, int, int, int, int, int, bool]]:
    scored = []
    for name, samples in history.items():
        if len(samples) < 2:
            continue
        first, last = samples[0], samples[-1]
        fd_delta = last.fd - first.fd
        estab_delta = last.estab - first.estab
        local_delta = last.local_match - first.local_match
        extra_delta = last.extra_match - first.extra_match
        peak_fd = max(s.fd for s in samples)
        peak_estab = max(s.estab for s in samples)
        growth_score = max(0, estab_delta) * 100 + max(0, fd_delta) * 2
        suspicious_score = max(0, local_delta) * 50 + max(0, extra_delta) * 25
        saturation_score = max(0, peak_estab) * 2 + max(0, peak_fd - 256) // 16
        score = growth_score + suspicious_score + saturation_score
        scored.append(
            (
                score,
                name,
                fd_delta,
                estab_delta,
                local_delta,
                extra_delta,
                peak_fd,
                peak_estab,
                last.running,
            )
        )
    return sorted(scored, reverse=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("hosts", nargs="*", help="host=mgmt_ip or just mgmt_ip")
    ap.add_argument("--hosts-file", help="Read host=addr pairs from a file, one per line")
    ap.add_argument("--user", default="root")
    ap.add_argument("--key", required=True)
    ap.add_argument("--interval", type=int, default=15)
    ap.add_argument("--count", type=int, default=20)
    ap.add_argument("--local-regex", default=r"a^")
    ap.add_argument("--extra-regex", default=r"10051|:445|:8080|:8007|:7680|:62022")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    host_map = parse_hosts(args.hosts_file, args.hosts)

    history: Dict[str, List[Sample]] = defaultdict(list)
    remote_counter: Counter[str] = Counter()

    for i in range(args.count):
        ts = time.time()
        rows = []
        for name, addr in host_map:
            res = probe_host(args.user, addr, args.key, args.local_regex, args.extra_regex)
            if "error" in res:
                rows.append((name, addr, {"error": res["error"]}))
                continue
            sample = Sample(
                ts=ts,
                pid=res.get("pid", ""),
                fd=int(res.get("fd", "0") or 0),
                estab=int(res.get("estab", "0") or 0),
                local_match=int(res.get("local_match", "0") or 0),
                extra_match=int(res.get("extra_match", "0") or 0),
                running=res.get("running", "0") == "1",
            )
            history[name].append(sample)
            for line in res.get("top_remote", "").splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].isdigit():
                    remote_counter[f"{name} -> {parts[1]}"] += int(parts[0])
            rows.append((name, addr, {**dataclasses.asdict(sample), "top_remote": res.get("top_remote", ""), "routes": res.get("routes", ""), "rules": res.get("rules", ""), "uci": res.get("uci", "")}))

        if args.json:
            print(json.dumps({"iteration": i + 1, "timestamp": ts, "rows": rows}))
        else:
            print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)))
            for name, addr, data in rows:
                if "error" in data:
                    print(f"{name} {addr} error={data['error']}")
                else:
                    print(
                        f"{name} {addr} pid={data['pid']} fd={data['fd']} "
                        f"estab={data['estab']} local_match={data['local_match']} "
                        f"extra_match={data['extra_match']} running={data['running']}"
                    )
                    if data.get("top_remote"):
                        print("TOP_REMOTE:")
                        print(data["top_remote"])
                    if data.get("routes"):
                        print("ROUTES:")
                        print(data["routes"])
                    if data.get("rules"):
                        print("RULES:")
                        print(data["rules"])
                    if data.get("uci"):
                        print("UCI:")
                        print(data["uci"])
            print("----")
        if i + 1 < args.count:
            time.sleep(args.interval)

    print("Ranked suspects:")
    for score, name, fd_delta, estab_delta, local_delta, extra_delta, peak_fd, peak_estab, running in ranked_scores(history):
        print(
            f"{name}: score={score} fd_delta={fd_delta} estab_delta={estab_delta} "
            f"local_delta={local_delta} extra_delta={extra_delta} "
            f"peak_fd={peak_fd} peak_estab={peak_estab} running={running}"
        )
    if remote_counter:
        print("Top repeated established destinations:")
        for pair, count in remote_counter.most_common(20):
            print(f"{count:5d} {pair}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
