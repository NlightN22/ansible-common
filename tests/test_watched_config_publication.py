"""Publishing must never expose intermediate files to a configuration watcher."""
import ctypes
import json
import os
from pathlib import Path
import select
import struct
import subprocess

from jinja2 import Environment, FileSystemLoader
import pytest

ROOT = Path(__file__).parents[1]


@pytest.fixture
def publisher(tmp_path):
    watched = tmp_path / 'watched'
    watched.mkdir()
    target = watched / 'routing.json'
    target.write_text(json.dumps({'rules': [{'outboundTag': 'old'}]}))
    stage = tmp_path / 'stage'
    template = (ROOT / 'roles/openwrt_route_control/templates/openwrt-route-control-runtime.sh.j2').read_text()
    script = tmp_path / 'helper'
    script.write_text(Environment(loader=FileSystemLoader(ROOT / "roles/openwrt_route_control/templates")).from_string(template).render(
        openwrt_route_control_runtime_rule_section='rule',
        openwrt_route_control_runtime_route_section='route',
        openwrt_route_control_runtime_staging_dir=str(stage)))
    script.chmod(0o755)
    candidate = tmp_path / 'candidate.json'
    return script, target, candidate


def run(publisher, content):
    script, target, candidate = publisher
    candidate.write_text(content)
    return subprocess.run([str(script), 'publish-xray-config', str(target), str(candidate)], capture_output=True, text=True)


def test_unchanged_json_does_not_touch_watched_file(publisher):
    _, target, _ = publisher
    before = (target.stat().st_ino, target.stat().st_mtime_ns, target.read_bytes())
    result = run(publisher, '{ "rules" : [ { "outboundTag" : "old" } ] }')
    assert result.returncode == 0, result.stderr
    assert 'changed=false' in result.stdout
    assert before == (target.stat().st_ino, target.stat().st_mtime_ns, target.read_bytes())


def test_invalid_json_leaves_live_configuration_intact(publisher):
    _, target, _ = publisher
    before = target.read_bytes()
    assert run(publisher, '{broken').returncode != 0
    assert target.read_bytes() == before


def test_watcher_observes_only_final_name(publisher):
    _, target, _ = publisher
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
    assert fd >= 0
    try:
        assert libc.inotify_add_watch(fd, os.fsencode(target.parent), 0x00000100 | 0x00000200 | 0x00000040 | 0x00000080 | 0x00000002) >= 0
        result = run(publisher, '{"rules":[{"outboundTag":"new"}]}')
        assert result.returncode == 0, result.stderr
        assert select.select([fd], [], [], 1)[0]
        events = os.read(fd, 65536)
        names = []
        while events:
            _, _, _, length = struct.unpack('iIII', events[:16])
            names.append(events[16:16+length].split(b'\0')[0].decode())
            events = events[16+length:]
        assert names and set(names) == {'routing.json'}
        assert json.loads(target.read_text())['rules'][0]['outboundTag'] == 'new'
    finally:
        os.close(fd)


def test_outbound_noop_preserves_live_file(publisher):
    script, target, _ = publisher
    before = target.stat().st_mtime_ns
    result = subprocess.run([str(script), 'replace-xray-outbound', str(target), 'old', '["old","new"]'], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert target.stat().st_mtime_ns == before


def test_cross_filesystem_staging_is_rejected(publisher, tmp_path):
    import tempfile
    if not Path('/dev/shm').is_dir() or os.stat('/dev/shm').st_dev == os.stat(tmp_path).st_dev:
        pytest.skip('Requires a separate staging filesystem')
    script, target, _ = publisher
    before = target.read_bytes()
    with tempfile.TemporaryDirectory(dir='/dev/shm') as other:
        script.write_text(script.read_text().replace(str(tmp_path / 'stage'), other))
        result = run(publisher, '{"rules":[{"outboundTag":"new"}]}')
        assert result.returncode != 0
        assert 'share a filesystem' in result.stderr
        assert target.read_bytes() == before
