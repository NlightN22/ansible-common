"""Exercise independent failover and emergency interception without a router."""
import importlib.util
import json
from pathlib import Path
import subprocess

import pytest
from ansible.errors import AnsibleFilterError

ROOT = Path(__file__).parents[1]
LIB = ROOT / 'scripts/openwrt/xp2p-policy'


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / f'plugins/filter/{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DNS = load('xp2p_dns_forward')


def decision(state=None, health=None, active=None, tun=True):
    policies = [{'id': name, 'candidate_tags': tags, 'dead_after_failures': 2,
                 'restore_after_successes': 2} for name, tags in
                [('regional', ['edge-a', 'direct']), ('external', ['edge-b', 'direct'])]]
    value = {'plan': {'policies': policies, 'dead_after_failures': 2, 'restore_after_successes': 2},
             'state': state or {}, 'health': health or {},
             'active': active or {'regional': 'edge-a', 'external': 'edge-b'}, 'tun_alive': tun}
    result = subprocess.run(['jq', '-f', str(LIB / 'decide.jq')], input=json.dumps(value),
                            text=True, capture_output=True, check=True)
    return json.loads(result.stdout)


def test_policy_failure_does_not_switch_the_other_policy():
    health = {'edge-a': {'healthy': False}, 'edge-b': {'healthy': True}}
    first = decision(health=health)
    second = decision(first, health)
    assert first['policies']['regional']['desired'] == 'edge-a'
    assert second['policies']['regional']['desired'] == 'direct'
    assert second['policies']['external']['desired'] == 'edge-b'


def test_recovery_hysteresis_is_independent():
    health = {'edge-a': {'healthy': True}, 'edge-b': {'healthy': False}}
    active = {'regional': 'direct', 'external': 'direct'}
    first = decision(health=health, active=active)
    second = decision(first, health, active)
    assert first['policies']['regional']['desired'] == 'direct'
    assert second['policies']['regional']['desired'] == 'edge-a'
    assert second['policies']['external']['desired'] == 'direct'


def test_tun_loss_disables_interception_and_recovery_requires_quorum():
    health = {'edge-a': {'healthy': True}, 'edge-b': {'healthy': True}}
    initial = {'intercept': {'enabled': True}}
    first = decision(initial, health, tun=False)
    second = decision(first, health, tun=False)
    assert first['intercept']['enabled']
    assert not second['intercept']['enabled']
    third = decision(second, health)
    fourth = decision(third, health)
    assert not third['intercept']['enabled']
    assert fourth['intercept']['enabled']


def test_switch_publication_preserves_other_rules_and_rejects_concurrent_change(tmp_path):
    plan = {'policies': [{'id': 'regional', 'rule_tags': ['secure-policy-regional'],
                          'candidate_tags': ['edge-a', 'direct']}]}
    choices = {'policies': {'regional': {'active': 'edge-a', 'desired': 'direct'}}}
    fragment = {'rules': [{'ruleTag': 'secure-policy-regional', 'outboundTag': 'edge-a'},
                          {'ruleTag': 'secure-policy-external', 'outboundTag': 'edge-b'}]}
    command = ['jq', '--argjson', 'plan', json.dumps(plan), '--argjson', 'decision', json.dumps(choices),
               '-f', str(LIB / 'select.jq')]
    result = subprocess.run(command, input=json.dumps(fragment), text=True, capture_output=True, check=True)
    output = json.loads(result.stdout)
    assert output['rules'][0]['outboundTag'] == 'direct'
    assert output['rules'][1] == fragment['rules'][1]
    fragment['rules'][0]['outboundTag'] = 'operator-change'
    assert subprocess.run(command, input=json.dumps(fragment), text=True, capture_output=True).returncode != 0


def observed():
    return {'state': {'entries': {'example.test': {'target': '192.0.2.53:53', 'server': '127.0.0.1#60000'}}},
            'listing': {'result': {'entries': [{'domain': 'example.test'}], 'intercept_enabled': False}},
            'servers': '/example.test/127.0.0.1#60000'}


def test_dns_is_idempotent_and_target_or_uci_drift_is_repaired():
    desired = [{'domain': 'example.test', 'target': '192.0.2.53:53'}]
    assert not DNS.xp2p_dns_forward_plan(desired, observed())['changes']
    desired[0]['target'] = '198.51.100.53:53'
    assert DNS.xp2p_dns_forward_plan(desired, observed())['changes'] == [dict(desired[0], state='present', intercept=False)]
    desired[0]['target'] = '192.0.2.53:53'
    drift = observed()
    drift['servers'] = ''
    assert DNS.xp2p_dns_forward_plan(desired, drift)['changes']


def test_dns_removes_only_explicit_domains_and_intercept_is_opt_in():
    assert not DNS.xp2p_dns_forward_plan([], observed())['changes']
    desired = [{'domain': 'example.test', 'state': 'absent'}]
    assert DNS.xp2p_dns_forward_plan(desired, observed())['changes'][0]['state'] == 'absent'
    desired = [{'domain': 'example.test', 'target': '192.0.2.53:53', 'intercept': True}]
    assert DNS.xp2p_dns_forward_plan(desired, observed())['changes']


@pytest.mark.parametrize('entry', [
    {'domain': 'bad;domain', 'target': '192.0.2.53:53'},
    {'domain': 'example.test', 'target': 'host.test:53'},
    {'domain': 'example.test', 'target': '192.0.2.53:0'},
    {'domain': 'example.test', 'target': '192.0.2.53:53', 'intercept': 'false'},
])
def test_dns_rejects_unsafe_model_values(entry):
    with pytest.raises(AnsibleFilterError):
        DNS.xp2p_dns_forward_plan([entry], observed())


def test_runtime_contract_validates_exclusions_and_quorum():
    policy = load('xp2p_policy')
    runtime = load('xp2p_policy_runtime')
    probes = [{'type': 'socks_http', 'url': f'https://probe{i}.example.test/',
               'expected_status': 200} for i in range(3)]
    transports = [{'id': 'edge', 'type': 'xp2p_xray', 'endpoint': {'address': '192.0.2.10'},
                   'dataplane': {'outbound_tag': 'edge'}, 'probes': probes,
                   'probe_policy': {'required_successes': 2}},
                  {'id': 'wan_direct', 'type': 'wan_direct'}]
    model = {'traffic_policies': [{'id': 'external', 'candidates': ['edge', 'wan_direct'],
                                  'match': {'network': 'tcp,udp'}}]}
    plan = policy.xp2p_policy_plan(model, transports)
    router = {'id': 'test-router', 'dataplane': {'intercept': {'enabled': True},
              'xp2p': {'routing_file': '/etc/xp2p/config-client/routing.json'}}}
    normalized = runtime.xp2p_policy_runtime(router, plan)
    assert '192.0.2.10/32' in normalized['intercept']['private_cidrs']
    assert normalized['transports']['edge']['required_successes'] == 2
    router['dataplane']['intercept']['table'] = 254
    with pytest.raises(AnsibleFilterError, match='system routing table'):
        runtime.xp2p_policy_runtime(router, plan)
