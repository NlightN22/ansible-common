"""Healthchecks use the same availability quorum as transport failover."""

import os
from pathlib import Path
import subprocess

from jinja2 import Environment, StrictUndefined
import yaml


TASKS = Path(__file__).parents[1] / "roles/three_x_ui_openwrt_routing/tasks/healthcheck_egress.yml"


def run_quorum(tmp_path, good_urls, egress_ip="200", accepted=()):
    curl = tmp_path / "curl"
    curl.write_text("#!/bin/sh\nfor arg do case \"$arg\" in " + "|".join(good_urls) + ") printf " + egress_ip + "; exit 0;; esac; done\nexit 22\n")
    curl.chmod(0o755)
    sleep = tmp_path / "sleep"
    sleep.write_text("#!/bin/sh\nexit 0\n")
    sleep.chmod(0o755)
    probes = [
        {"name": "echo", "url": "https://echo.invalid/", "expected_public_ip": "192.0.2.1",
         "accepted_public_ips": list(accepted)},
        {"name": "one", "url": "https://one.invalid/", "expected_status": 200},
        {"name": "two", "url": "https://two.invalid/", "expected_status": 200},
    ]
    task = yaml.safe_load(TASKS.read_text())[0]
    script = Environment(undefined=StrictUndefined).from_string(task["ansible.builtin.raw"]).render(
        inventory_hostname="edge", management_generated_model={}, hostvars={},
        openwrt_xp2p_three_x_ui_routing={"socks_port": 51180, "socks_egress_checks": probes},
        openwrt_xp2p_three_x_ui_intercept_failover_required_probe_successes=2,
    )
    return subprocess.run(["sh", "-c", script], env=dict(os.environ, PATH=str(tmp_path) + ":" + os.environ["PATH"]), capture_output=True, text=True)


def test_two_availability_probes_can_pass_with_failed_echo(tmp_path):
    result = run_quorum(tmp_path, ["https://one.invalid/", "https://two.invalid/"])
    assert result.returncode == 0, result.stdout + result.stderr
    assert "SOCKS_PROBE_SUCCESSES=2 REQUIRED=2" in result.stdout


def test_one_success_does_not_satisfy_two_probe_quorum(tmp_path):
    result = run_quorum(tmp_path, ["https://one.invalid/"])
    assert result.returncode != 0


def test_egress_of_a_declared_fallback_transport_is_accepted(tmp_path):
    result = run_quorum(tmp_path, ["https://echo.invalid/"], "192.0.2.2", ["192.0.2.1", "192.0.2.2"])
    assert "EGRESS_IP_MISMATCH" not in result.stdout, result.stdout
    assert "SOCKS_PROBE_SUCCESSES=1" in result.stdout


def test_egress_outside_the_declared_transports_is_rejected(tmp_path):
    result = run_quorum(tmp_path, ["https://echo.invalid/"], "198.51.100.9", ["192.0.2.1", "192.0.2.2"])
    assert "SOCKS_EGRESS_IP_MISMATCH" in result.stdout
