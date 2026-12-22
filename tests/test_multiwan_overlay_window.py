"""Exercise WAN windows that begin after an overlay health cycle starts."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[1]
LIB = ROOT / 'scripts/openwrt/xp2p-policy'


def script(path, content):
    path.write_text('#!/bin/sh\n'+content);path.chmod(0o755);return str(path)


def fixture(tmp_path):
    window = tmp_path / 'window'
    guard = script(tmp_path / 'guard', '[ -f "$WINDOW" ]\n')
    routing = tmp_path / 'routing.json'
    routing.write_text(json.dumps({'rules': [{'ruleTag': 'secure-policy-main', 'outboundTag': 'proxy'}]}))
    config = tmp_path / 'config.json'
    config.write_text(json.dumps({'id': 'test', 'interval_seconds': 5,
        'routing_file': str(routing), 'live_file': str(tmp_path / 'live.json'),
        'policies': [{'id': 'main', 'rule_tags': ['secure-policy-main'], 'candidate_tags': ['proxy', 'wan_direct']}]}))
    return dict(os.environ, WINDOW=str(window), OPENWRT_UNDERLAY_GUARD=guard), window, config, routing


def test_window_starting_during_probes_freezes_publication_and_interception(tmp_path):
    env, window, config, routing = fixture(tmp_path)
    lib = tmp_path / 'lib';lib.mkdir()
    (lib / 'probes.sh').write_text('measure_transports() { touch "$WINDOW"; echo "{}" > "$work/health.json"; }\n')
    (lib / 'publication.sh').write_text('publish_policy_decisions() { touch "$PUBLISHED"; }\n')
    control = script(tmp_path / 'control', 'touch "$CONTROLLED"\n')
    env.update(POLICY_LIB=str(lib), POLICY_STATE_DIR=str(tmp_path / 'state'),
               POLICY_INTERCEPT_CONTROL=control, PUBLISHED=str(tmp_path / 'published'), CONTROLLED=str(tmp_path / 'controlled'))
    before = routing.read_text()
    subprocess.run([str(LIB / 'run'), 'once', str(config)], env=env, check=True)
    assert window.exists() and routing.read_text() == before
    assert not (tmp_path / 'published').exists() and not (tmp_path / 'controlled').exists()


def test_publication_boundary_refuses_new_decision_inside_window(tmp_path):
    env, window, config, routing = fixture(tmp_path);window.touch()
    work = tmp_path / 'work';work.mkdir()
    (work / 'decision.json').write_text(json.dumps({'policies': {'main': {'active': 'proxy', 'desired': 'wan_direct'}}}))
    publisher = script(tmp_path / 'publisher', 'touch "$PUBLISHED"\n')
    before = routing.read_bytes()
    env.update(config=str(config), work=str(work), routing=str(routing), lib=str(LIB), publisher=publisher,
               routing_before=hashlib.sha256(before).hexdigest(), underlay_guard=env['OPENWRT_UNDERLAY_GUARD'],
               PUBLISHED=str(tmp_path / 'published'))
    result = subprocess.run(['sh', '-c', 'set -eu; . "$lib/publication.sh"; publish_policy_decisions'], env=env)
    assert result.returncode == 2 and routing.read_bytes() == before
    assert not (tmp_path / 'published').exists()


@pytest.mark.parametrize('inside_window', [True, False])
def test_legacy_direct_fallback_rechecks_window_at_mutation_boundary(tmp_path, inside_window):
    env, window, _, _ = fixture(tmp_path)
    if inside_window:window.touch()
    template = (ROOT / 'roles/openwrt_transport_failover/templates/openwrt-transport-failover.sh.j2').read_text()
    function = template.split('disable_intercept_rule() {', 1)[1].split('\nenable_intercept_rule()', 1)[0]
    helper = script(tmp_path / 'helper', 'touch "$SWITCHED"\n')
    env.update(underlay_guard=env['OPENWRT_UNDERLAY_GUARD'], route_control_helper=helper,
               rule_section='test', SWITCHED=str(tmp_path / 'switched'))
    subprocess.run(['sh', '-c', 'set -eu; intercept_disabled() { return 1; }; log() { :; };\n'
                    'disable_intercept_rule() {'+function+'\ndisable_intercept_rule'], env=env, check=True)
    assert (tmp_path / 'switched').exists() == (not inside_window)
