"""Stable failover services must not restart on each scheduled reconciliation."""
from pathlib import Path
import subprocess
from jinja2 import Environment
import yaml

TASKS = Path(__file__).parents[1] / 'roles/wireguard_openwrt_endpoint_failover_apply/tasks/main.yml'


def run_service(tmp_path, changed=False, running=True):
    service = tmp_path / 'service'
    log = tmp_path / 'calls'
    service.write_text('#!/bin/sh\necho "$1" >> ' + str(log) + '\ncase "$1" in running) exit ' + ('0' if running else '1') + ';; esac\n')
    service.chmod(0o755)
    env = Environment()
    env.filters['bool'] = bool
    task = next(t for t in yaml.safe_load(TASKS.read_text()) if t['name']=='Enable and reconcile WireGuard endpoint failover service')
    script = env.from_string(task['ansible.builtin.raw']).render(
        openwrt_wireguard_failover_service_path=str(service),
        openwrt_wireguard_failover_install={'changed': changed},
        openwrt_wireguard_failover_service_install={'changed': False})
    subprocess.run(['sh', '-c', script], check=True, capture_output=True)
    return log.read_text().splitlines()


def test_stable_service_is_not_restarted(tmp_path):
    assert run_service(tmp_path) == ['enabled', 'running']


def test_changed_script_restarts_service(tmp_path):
    assert run_service(tmp_path, changed=True) == ['enabled', 'restart']


def test_stopped_service_is_started(tmp_path):
    assert run_service(tmp_path, running=False) == ['enabled', 'running', 'start']
