#!/usr/bin/env python3
"""Bisect XP2P client groups to isolate loop or traffic storm suspects."""

from __future__ import annotations

import argparse
import os
import json
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Sequence


ROOT_DIR = Path(os.environ.get("INFRA_PROJECT_DIR", os.getcwd()))
DEFAULT_INVENTORY = ROOT_DIR / "inventory/prod"


@dataclass(frozen=True)
class ObserverMetric:
    host: str
    fd: int
    established: int
    local_match: int
    extra_match: int
    running: bool
    raw: str

    @property
    def score(self) -> int:
        return self.established * 100 + self.local_match * 50 + self.extra_match * 25 + max(0, self.fd - 256)


def run(cmd: Sequence[str], timeout: int = 60, check: bool = False) -> subprocess.CompletedProcess[str]:
    cp = subprocess.run(
        list(cmd),
        cwd=ROOT_DIR,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if check and cp.returncode != 0:
        raise RuntimeError(f"command failed: {shlex.join(cmd)}\n{cp.stdout}\n{cp.stderr}")
    return cp


def ansible_base(inventory: str) -> list[str]:
    return ["ansible", "-i", inventory]


def list_hosts(inventory: str, pattern: str) -> list[str]:
    cp = run([*ansible_base(inventory), pattern, "--list-hosts"], timeout=60, check=True)
    hosts: list[str] = []
    for line in cp.stdout.splitlines():
        value = line.strip()
        if value and not value.startswith("hosts "):
            hosts.append(value)
    return hosts


def host_pattern(hosts: Iterable[str]) -> str:
    return ":".join(hosts)


def run_raw(inventory: str, hosts: Sequence[str], command: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    if not hosts:
        raise ValueError("empty host list")
    return run(
        [
            *ansible_base(inventory),
            host_pattern(hosts),
            "-m",
            "ansible.builtin.raw",
            "-a",
            command,
        ],
        timeout=timeout,
    )


def parse_key_values(raw: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw.replace("\r", " ").replace("\n", " ").split():
        if "=" in item:
            key, value = item.split("=", 1)
            parsed[key.strip()] = value.strip()
    return parsed


def collect_observer_metrics(
    inventory: str,
    observers: Sequence[str],
    local_regex: str,
    extra_regex: str,
    timeout: int,
) -> list[ObserverMetric]:
    remote = f"""
local_regex={shlex.quote(local_regex)}
extra_regex={shlex.quote(extra_regex)}
pid=$(pidof xray 2>/dev/null | awk '{{print $1}}')
fd=0
if [ -n "$pid" ] && [ -d "/proc/$pid/fd" ]; then
  fd=$(ls "/proc/$pid/fd" 2>/dev/null | wc -l)
fi
if command -v netstat >/dev/null 2>&1; then
  tcp_dump="$(netstat -tan 2>/dev/null || true)"
elif command -v ss >/dev/null 2>&1; then
  tcp_dump="$(ss -tan 2>/dev/null || true)"
else
  tcp_dump="$(awk 'NR>1 {{print}}' /proc/net/tcp /proc/net/tcp6 2>/dev/null || true)"
fi
estab=$(printf '%s\\n' "$tcp_dump" | awk '/ESTABLISHED|ESTAB/ || $4=="01" {{c++}} END {{print c+0}}')
local_match=$(printf '%s\\n' "$tcp_dump" | grep -Ec "$local_regex" 2>/dev/null || true)
extra_match=$(printf '%s\\n' "$tcp_dump" | grep -Ec "$extra_regex" 2>/dev/null || true)
running=0
if /etc/init.d/xp2p-client running >/dev/null 2>&1; then
  running=1
fi
echo "fd=$fd established=$estab local_match=$local_match extra_match=$extra_match running=$running"
"""
    cp = run_raw(inventory, observers, remote, timeout=timeout)
    if cp.returncode != 0:
        raise RuntimeError(f"failed to collect observer metrics\n{cp.stdout}\n{cp.stderr}")
    metrics: list[ObserverMetric] = []
    current_host = ""
    current_lines: list[str] = []
    for line in cp.stdout.splitlines():
        if " | " in line and ("SUCCESS" in line or "FAILED" in line or "UNREACHABLE" in line):
            if current_host:
                metrics.append(metric_from_output(current_host, "\n".join(current_lines)))
            current_host = line.split(" | ", 1)[0].strip()
            current_lines = []
            continue
        if current_host:
            current_lines.append(line)
    if current_host:
        metrics.append(metric_from_output(current_host, "\n".join(current_lines)))
    if not metrics:
        raise RuntimeError("observer metric collection returned no host output")
    return metrics


def metric_from_output(host: str, raw: str) -> ObserverMetric:
    parsed = parse_key_values(raw)
    return ObserverMetric(
        host=host,
        fd=int(parsed.get("fd", "0") or 0),
        established=int(parsed.get("established", "0") or 0),
        local_match=int(parsed.get("local_match", "0") or 0),
        extra_match=int(parsed.get("extra_match", "0") or 0),
        running=parsed.get("running", "0") == "1",
        raw=raw.strip(),
    )


def total_score(metrics: Sequence[ObserverMetric]) -> int:
    return sum(metric.score for metric in metrics)


def print_metrics(label: str, metrics: Sequence[ObserverMetric]) -> None:
    print(f"{label}: total_score={total_score(metrics)}")
    for metric in metrics:
        print(
            f"  {metric.host}: score={metric.score} fd={metric.fd} "
            f"established={metric.established} local_match={metric.local_match} "
            f"extra_match={metric.extra_match} running={metric.running}"
        )


def service_action(inventory: str, hosts: Sequence[str], action: str, execute: bool) -> None:
    if not hosts:
        return
    command = f"/etc/init.d/xp2p-client {action}"
    print(f"{'EXEC' if execute else 'DRY-RUN'} {action}: {', '.join(hosts)}")
    if execute:
        cp = run_raw(inventory, hosts, command, timeout=180)
        if cp.returncode != 0:
            print(cp.stdout, file=sys.stderr)
            print(cp.stderr, file=sys.stderr)
            raise RuntimeError(f"failed to {action} xp2p-client on {', '.join(hosts)}")


def split_half(hosts: Sequence[str]) -> tuple[list[str], list[str]]:
    midpoint = max(1, len(hosts) // 2)
    return list(hosts[:midpoint]), list(hosts[midpoint:])


def write_report(path: Path | None, payload: dict) -> None:
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"Report written: {path}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", default=str(DEFAULT_INVENTORY))
    parser.add_argument("--candidate-pattern", required=True)
    parser.add_argument("--observer-pattern", required=True)
    parser.add_argument("--execute", action="store_true", help="Actually stop/start xp2p-client during bisection.")
    parser.add_argument("--no-restore", action="store_true", help="Leave stopped clients stopped. Use only for manual isolation.")
    parser.add_argument("--settle-seconds", type=int, default=30)
    parser.add_argument("--threshold-percent", type=int, default=35)
    parser.add_argument("--local-regex", default=r"a^")
    parser.add_argument("--extra-regex", default=r"10051|:445|:8080|:8007|:7680|:62022")
    parser.add_argument("--report", default="")
    args = parser.parse_args()

    candidates = list_hosts(args.inventory, args.candidate_pattern)
    observers = list_hosts(args.inventory, args.observer_pattern)
    if not candidates:
        raise SystemExit(f"No candidates matched {args.candidate_pattern!r}.")
    if not observers:
        raise SystemExit(f"No observers matched {args.observer_pattern!r}.")

    print(f"Candidates ({len(candidates)}): {', '.join(candidates)}")
    print(f"Observers ({len(observers)}): {', '.join(observers)}")
    if not args.execute:
        print("Dry-run mode: add --execute to stop/start xp2p-client during bisection.")

    stopped: set[str] = set()
    rounds: list[dict] = []
    suspects = candidates[:]

    try:
        baseline = collect_observer_metrics(
            args.inventory,
            observers,
            args.local_regex,
            args.extra_regex,
            timeout=120,
        )
        print_metrics("baseline", baseline)
        baseline_score = total_score(baseline)

        while len(suspects) > 1:
            left, right = split_half(suspects)
            print(f"\nTesting half ({len(left)}/{len(suspects)}): {', '.join(left)}")
            service_action(args.inventory, left, "stop", args.execute)
            stopped.update(left)
            if args.execute and args.settle_seconds > 0:
                time.sleep(args.settle_seconds)

            after = collect_observer_metrics(
                args.inventory,
                observers,
                args.local_regex,
                args.extra_regex,
                timeout=120,
            )
            print_metrics("after_stop", after)
            after_score = total_score(after)
            improvement = baseline_score - after_score
            improvement_percent = int((improvement * 100) / baseline_score) if baseline_score > 0 else 0
            print(f"improvement={improvement} improvement_percent={improvement_percent}")

            round_data = {
                "tested": left,
                "remaining": right,
                "baseline_score": baseline_score,
                "after_score": after_score,
                "improvement_percent": improvement_percent,
            }
            rounds.append(round_data)

            service_action(args.inventory, left, "start", args.execute)
            stopped.difference_update(left)
            if args.execute and args.settle_seconds > 0:
                time.sleep(args.settle_seconds)
            restored = collect_observer_metrics(
                args.inventory,
                observers,
                args.local_regex,
                args.extra_regex,
                timeout=120,
            )
            print_metrics("after_restore", restored)

            if improvement_percent >= args.threshold_percent:
                suspects = left
                baseline = restored
                baseline_score = total_score(restored)
                print("Decision: suspect is inside the stopped half.")
            else:
                suspects = right
                baseline = restored
                baseline_score = total_score(restored)
                print("Decision: suspect is probably in the other half.")

        print(f"\nFinal suspect set: {', '.join(suspects)}")
        report_path = Path(args.report) if args.report else None
        write_report(
            report_path,
            {
                "candidates": candidates,
                "observers": observers,
                "threshold_percent": args.threshold_percent,
                "execute": args.execute,
                "rounds": rounds,
                "suspects": suspects,
            },
        )
        return 0
    finally:
        if stopped and not args.no_restore:
            print(f"\nRestoring stopped clients: {', '.join(sorted(stopped))}")
            service_action(args.inventory, sorted(stopped), "start", args.execute)


if __name__ == "__main__":
    raise SystemExit(main())
