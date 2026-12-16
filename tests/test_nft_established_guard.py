"""WAN guard ordering recognizes both deployed nftables accept forms."""
from pathlib import Path
import os
import subprocess
import yaml
import pytest

TASKS = Path(__file__).parents[1] / 'roles/three_x_ui_openwrt_routing/tasks/healthcheck.yml'


@pytest.mark.parametrize('accept', [
    'ct state established,related accept',
    'ct state vmap { established : accept, related : accept }',
])
def test_live_accept_line_is_found_after_guard(tmp_path, accept):
    task = next(t for t in yaml.safe_load(TASKS.read_text()) if t['name']=='Check required internet access WAN egress guard state')
    statement = next(line.strip() for line in task['ansible.builtin.raw'].splitlines() if line.strip().startswith('established_line='))
    nft = tmp_path / 'nft'
    nft.write_text("#!/bin/sh\nprintf '%s\\n' 'chain forward {' 'ip daddr 192.0.2.1 counter reject' '" + accept + "' '}'\n")
    nft.chmod(0o755)
    result = subprocess.run(['sh', '-c', statement + '\ntest "$established_line" = 3'], env=dict(os.environ, PATH=str(tmp_path)+':'+os.environ['PATH']), capture_output=True)
    assert result.returncode == 0, result.stderr
