"""Large routing fragments survive bounded SSH commands without remote base64."""

import json
from pathlib import Path
import shlex
import subprocess

from jinja2 import Environment
import yaml


def test_long_fragment_with_shell_characters_round_trips_in_bounded_commands(tmp_path):
    tasks = yaml.safe_load((Path(__file__).parents[1] / 'roles/three_x_ui_openwrt_routing/tasks/reconcile.yml').read_text())
    task = next(t for t in tasks if t['name'].startswith('Stage authoritative fragment'))
    expected = {'rules': [{'domain': ["a'b.invalid", '$(exit 9).invalid'] + ['host%d.invalid' % i for i in range(2000)], 'outboundTag': 'proxy'}]}
    serialized = json.dumps(expected)
    stage = tmp_path / 'routing.json'
    environment = Environment()
    environment.filters['quote'] = shlex.quote
    template = environment.from_string(task['ansible.builtin.raw'].replace('/tmp/openwrt-reconcile-routing.json', str(stage)))
    for index, offset in enumerate(range(0, len(serialized), 2048)):
        command = template.render(routing_chunk_index=index, item=serialized[offset:offset + 2048])
        assert len(command.encode()) < 4096
        subprocess.run(['sh', '-c', command], check=True)
    assert json.loads(stage.read_text()) == expected
