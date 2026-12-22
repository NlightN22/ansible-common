"""Behavioral model, state-machine and ownership safety tests."""
import importlib.util
import json
from pathlib import Path
import subprocess
from copy import deepcopy

import pytest
from ansible.errors import AnsibleFilterError

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'plugins/filter' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODEL = {'id': 'test', 'mode': 'failover', 'routers': [{'host': 'router', 'wan_uplinks': [
    {'id': 'primary', 'interface': 'wan', 'priority': 10, 'table': 201, 'probes': [
        {'id': 'p' + str(i), 'url': f'https://probe{i}.example.test/', 'address': f'8.8.8.{i}',
         'expected_status': 200} for i in range(1, 4)]},
    {'id': 'backup', 'interface': 'lan', 'via': '192.168.1.1', 'priority': 20, 'table': 202,
     'probes': [{'id': 'p' + str(i), 'url': f'https://probe{i}.example.test/', 'address': f'8.8.8.{i}',
                 'expected_status': 200} for i in range(1, 4)]}]}]}
OBSERVED = {'interfaces': {'interface': [
    {'interface': 'wan', 'l3_device': 'pppoe-wan', 'proto': 'pppoe',
     'ipv4-address': [{'address': '1.2.3.4', 'mask': 32}],
     'route': [{'target': '0.0.0.0', 'mask': 0, 'nexthop': '1.2.3.1'}]},
    {'interface': 'lan', 'l3_device': 'br-lan',
     'ipv4-address': [{'address': '192.168.1.2', 'mask': 24}]}]}}


def test_distinct_probe_selectors_for_shared_destination_and_routed_backup():
    plan = load('openwrt_multiwan').multiwan_plan(MODEL, 'router', OBSERVED)
    a, b = plan['wan_uplinks']
    assert a['device'] == 'pppoe-wan' and a['gateway_from_netifd']
    assert b['via'] == '192.168.1.1' and b['source'] == '192.168.1.2'
    assert a['probes'][0]['address'] == b['probes'][0]['address']
    assert a['source'] != b['source'] and a['probes'][0]['rule_priority'] != b['probes'][0]['rule_priority']


@pytest.mark.parametrize('mutation', ['table', 'probe', 'gateway', 'mode', 'priority', 'injection'])
def test_invalid_models_fail_before_mutation(mutation):
    model = deepcopy(MODEL)
    router = model['routers'][0]
    if mutation == 'table': router['wan_uplinks'][1]['table'] = 201
    if mutation == 'probe': router['wan_uplinks'][0]['probes'] = router['wan_uplinks'][0]['probes'][:1]
    if mutation == 'gateway': router['wan_uplinks'][1]['via'] = '192.168.1.2'
    if mutation == 'mode': model['mode'] = 'balance'
    if mutation == 'priority': router['wan_uplinks'][1]['priority'] = 10
    if mutation == 'injection': router['wan_uplinks'][0]['id'] = 'a;reboot'
    with pytest.raises(AnsibleFilterError):
        load('openwrt_multiwan').multiwan_plan(model, 'router', OBSERVED)


def test_existing_foreign_route_table_and_rule_are_rejected():
    module = load('openwrt_multiwan')
    for field, value in [('routes', 'default via 1.2.3.1 table 201'), ('rules', '50: from all lookup 201')]:
        observed = deepcopy(OBSERVED); observed[field] = value
        with pytest.raises(AnsibleFilterError): module.multiwan_plan(MODEL, 'router', observed)


def step(state, health, now, failback='automatic'):
    plan = load('openwrt_multiwan').multiwan_plan(MODEL, 'router', OBSERVED)
    plan['failback'] = failback
    return json.loads(subprocess.check_output(['jq', '-f', str(ROOT / 'scripts/openwrt/multiwan/decide.jq')],
        input=json.dumps({'plan': plan, 'state': state, 'health': {k: {'healthy': v} for k, v in health.items()},
                          'now': now}).encode()))


def test_hysteresis_and_bounded_grace_when_all_channels_fail():
    state = step({}, {'primary': True, 'backup': True}, 0)
    for now in range(5, 45, 5): state = step(state, {'primary': True, 'backup': True}, now)
    first = step(state, {'primary': False, 'backup': True}, 45)
    assert first['active'] == 'primary' and first['grace_until'] == 90
    second = step(first, {'primary': False, 'backup': True}, 50)
    third = step(second, {'primary': False, 'backup': True}, 55)
    assert third['active'] == 'backup'
    for now in range(60, 180, 5): third = step(third, {'primary': False, 'backup': False}, now)
    assert third['active'] == '' and third['grace_until'] < 180


@pytest.mark.parametrize('mode,expected', [('automatic', 'primary'), ('manual', 'backup')])
def test_stable_failback_and_manual_hold(mode, expected):
    state = {'active': 'backup', 'links': {'primary': {'failures': 3, 'successes': 0, 'healthy_since': 0},
                                          'backup': {'failures': 0, 'successes': 9, 'healthy_since': 0}}}
    for now in range(100, 160, 5):
        state = step(state, {'primary': True, 'backup': True}, now, mode)
        assert state['active'] == 'backup'
    state = step(state, {'primary': True, 'backup': True}, 160, mode)
    assert state['active'] == expected


def test_aggregate_cleanup_requires_model_and_checks_exact_probe_rules():
    module = load('multiwan_route_intents')
    observed = "network.mw_primary_p0=rule\nnetwork.mw_primary_p0.src='1.2.3.4/32'\nnetwork.mw_primary_p0.dest='8.8.8.1/32'\nnetwork.mw_primary_p0.in='loopback'\nnetwork.mw_primary_p0.lookup='201'\nnetwork.mw_primary_p0.priority='50'"
    with pytest.raises(AnsibleFilterError): module.multiwan_route_intents({}, 'router', observed)
    result = module.multiwan_route_intents({'openwrt_multiwan': MODEL}, 'router', observed)
    assert any(r['lookup'] == '201' and r['iif'] == 'lo' for r in result['rules'])
    with pytest.raises(AnsibleFilterError):
        module.multiwan_route_intents({'openwrt_multiwan': MODEL}, 'router', observed.replace("lookup='201'", "lookup='100'"))


def test_route_owner_audit_is_read_only_and_selected_routes_are_reconstructable(tmp_path):
    import os
    bindir = tmp_path / 'bin'; bindir.mkdir()
    mock = bindir / 'mock'
    mock.write_text('''#!/usr/bin/env python3
import os,sys,json
from pathlib import Path
root=Path(os.environ['MOCK_ROOT']);name=Path(sys.argv[0]).name;args=sys.argv[1:]
store=root/'uci.json';data=json.loads(store.read_text()) if store.exists() else {}
if name=='uci':
 if args and args[0]=='-q':args=args[1:]
 op=args[0]
 if op=='get':
  if args[1] in data:print(data[args[1]])
  else:sys.exit(1)
 elif op=='set':
  key,value=args[1].split('=',1);data[key]=value;store.write_text(json.dumps(data))
 elif op=='delete':
  data.pop(args[1],None);store.write_text(json.dumps(data))
 elif op!='commit':sys.exit(2)
elif name=='ip':
 routes_file=root/'routes.json';routes=json.loads(routes_file.read_text()) if routes_file.exists() else {}
 if 'show' not in args:
  with (root/'ip.log').open('a') as f:f.write(' '.join(args)+'\\n')
 if args[1:3]==['route','replace']:
  words=args[3:];table=words[words.index('table')+1] if 'table' in words else 'main'
  metric=words[words.index('metric')+1] if 'metric' in words else '0'
  target=words[1] if words[0]=='unreachable' else words[0];target=target.removesuffix('/32')
  if words[0]=='unreachable':words[1]=target
  else:words[0]=target
  if 'table' in words:
   i=words.index('table');del words[i:i+2]
  routes[table+'|'+target+'|'+metric]=' '.join(words);routes_file.write_text(json.dumps(routes))
 if args[1:3]==['route','show']:
  table=args[args.index('table')+1];target=args[-1].removesuffix('/32')
  for key,value in routes.items():
   if key.startswith(table+'|'+target+'|'):print(value)
else:sys.exit(2)
''')
    mock.chmod(0o755)
    for name in ('uci', 'ip'): (bindir / name).symlink_to(mock)
    env = dict(os.environ, MOCK_ROOT=str(tmp_path), PATH=str(bindir) + ':' + os.environ['PATH'])
    plan = load('openwrt_multiwan').multiwan_plan(MODEL, 'router', OBSERVED)
    plan['endpoint_routes'] = [{'destination': '9.9.9.9/32', 'policy': 'follow_active'}]
    config = tmp_path / 'config.json';config.write_text(json.dumps(plan))
    command = [str(ROOT / 'scripts/openwrt/route-control/multiwan')]
    def run(*args):
        return subprocess.check_output(command + [*args[:1], str(config), *args[1:]], env=env, text=True)
    assert 'changed=true' in run('audit', 'primary')
    assert not (tmp_path / 'uci.json').exists() and not (tmp_path / 'ip.log').exists()
    run('select', 'primary')
    assert 'changed=false' in run('audit', 'primary')
    before = (tmp_path / 'ip.log').read_text().count('route replace')
    run('select', 'primary')
    assert (tmp_path / 'ip.log').read_text().count('route replace') == before
    run('select', 'backup')
    data = json.loads((tmp_path / 'uci.json').read_text())
    assert data['network.wan.metric'] == '1010'
    assert data['network.mw_active.gateway'] == '192.168.1.1'
    assert data['network.mw_endpoint_0.gateway'] == '192.168.1.1'
    run('select', '')
    assert 'changed=false' in run('audit', '')
    data = json.loads((tmp_path / 'uci.json').read_text())
    assert data['network.mw_active.type'] == 'unreachable'
    assert 'network.mw_active.gateway' not in data
    log = (tmp_path / 'ip.log').read_text()
    assert 'flush' not in log and 'table 100' not in log
    assert 'unreachable default table 201' in log
    assert 'from 192.168.1.2/32 to 8.8.8.1/32 iif lo lookup 202' in log
    run('rollback')
    log = (tmp_path / 'ip.log').read_text()
    assert 'rule del priority 50 from 1.2.3.4/32 to 8.8.8.1/32 iif lo lookup 201' in log
    assert 'route del unreachable default table 202 metric 32767' in log


def test_http_status_sets_are_explicit_and_bounded():
    model = deepcopy(MODEL)
    model['routers'][0]['wan_uplinks'][0]['probes'][0]['expected_status'] = [200, 302]
    result = load('openwrt_multiwan').multiwan_plan(model, 'router', OBSERVED)
    assert result['wan_uplinks'][0]['probes'][0]['expected_statuses'] == [200, 302]


def test_failed_route_publication_preserves_failure_counters_and_retries(tmp_path):
    import os
    plan = load('openwrt_multiwan').multiwan_plan(MODEL, 'router', OBSERVED)
    config = tmp_path / 'config.json';config.write_text(json.dumps(plan))
    bindir = tmp_path / 'bin';bindir.mkdir()
    curl = bindir / 'curl'
    curl.write_text('''#!/bin/sh
code=200
while [ "$#" -gt 0 ]; do
 case "$1" in
 --interface) [ "$2" != 1.2.3.4 ] || code=500; shift 2 ;;
 -o) : > "$2"; shift 2 ;;
 *) shift ;;
 esac
done
printf '%s' "$code"
''');curl.chmod(0o755)
    owner = tmp_path / 'owner'
    owner.write_text('''#!/bin/sh
case "$1" in
 resolve) cat "$2" ;;
 probes) exit 0 ;;
 select) [ -e "$MOCK_RECOVER" ] ;;
esac
''');owner.chmod(0o755)
    state_dir = tmp_path / 'state';state_dir.mkdir()
    state = {'active': 'primary', 'links': {'primary': {'failures': 0, 'successes': 9, 'healthy_since': 1},
                                          'backup': {'failures': 0, 'successes': 9, 'healthy_since': 1}}}
    state_file = state_dir / 'state.json';state_file.write_text(json.dumps(state))
    recovered = tmp_path / 'recovered'
    env = dict(os.environ, PATH=str(bindir) + ':' + os.environ['PATH'],
               MULTIWAN_ROUTE_OWNER=str(owner), MULTIWAN_STATE_DIR=str(state_dir), MOCK_RECOVER=str(recovered))
    command = [str(ROOT / 'scripts/openwrt/multiwan/run'), 'once', str(config)]
    for i in range(1, 4):
        result = subprocess.run(command, env=env, capture_output=True, text=True)
        assert result.returncode == 1, result.stderr
        state = json.loads(state_file.read_text())
        assert state['links']['primary']['failures'] == i and not state['route_apply_ok']
    recovered.touch()
    subprocess.run(command, env=env, check=True)
    assert json.loads(state_file.read_text())['active'] == 'backup'


@pytest.mark.parametrize('is_shell', [True, False])
def test_rendered_artifact_publication_has_valid_shell_syntax(is_shell):
    import yaml
    from jinja2 import Environment
    from shlex import quote
    tasks = yaml.safe_load((ROOT / 'roles/openwrt_multiwan/tasks/deploy_file.yml').read_text())
    environment = Environment(trim_blocks=True, lstrip_blocks=True)
    environment.filters['quote'] = quote
    command = environment.from_string(tasks[1]['ansible.builtin.raw']).render(
        multiwan_artifact={'target': '/usr/libexec/test', 'shell': is_shell})
    subprocess.run(['sh', '-n'], input=command.encode(), check=True)


def test_explicit_probe_waits_for_controller_lock_and_returns_json(tmp_path):
    import os
    config = tmp_path / 'config.json'
    config.write_text(json.dumps(load('openwrt_multiwan').multiwan_plan(MODEL, 'router', OBSERVED)))
    owner = tmp_path / 'owner';owner.write_text('#!/bin/sh\n[ "$1" != resolve ] || cat "$2"\n');owner.chmod(0o755)
    bindir = tmp_path / 'bin';bindir.mkdir()
    curl = bindir / 'curl';curl.write_text('#!/bin/sh\nprintf 200\n');curl.chmod(0o755)
    state = tmp_path / 'state';lock = state / 'lock';lock.mkdir(parents=True)
    (lock / 'pid').write_text(str(os.getpid()))
    env = dict(os.environ, PATH=str(bindir) + ':' + os.environ['PATH'],
               MULTIWAN_ROUTE_OWNER=str(owner), MULTIWAN_STATE_DIR=str(state))
    process = subprocess.Popen([str(ROOT / 'scripts/openwrt/multiwan/run'), 'probe', str(config)],
                               env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        with pytest.raises(subprocess.TimeoutExpired): process.wait(timeout=0.25)
    finally:
        (lock / 'pid').unlink();lock.rmdir()
    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 0, stderr
    assert all(link['healthy'] for link in json.loads(stdout).values())


def test_aggregate_audit_preserves_exact_owned_routes_and_parses_uci_route_type():
    routes = 'default via 1.2.3.1 dev pppoe-wan table 201 metric 10\nunreachable default table 201 metric 32767\n'
    routes += 'default via 192.168.1.1 dev br-lan table 202 metric 10\nunreachable default table 202 metric 32767\n'
    routes += '9.9.9.9 via 192.168.1.1 dev br-lan table 202 metric 10\n'
    uci = "network.mw_primary_probe=route\nnetwork.mw_primary_probe.type='unicast'\nnetwork.mw_primary_probe.interface='wan'\nnetwork.mw_primary_probe.target='0.0.0.0/0'\nnetwork.mw_primary_probe.table='201'\nnetwork.mw_primary_probe.metric='10'\n"
    uci += "network.mw_primary_stop=route\nnetwork.mw_primary_stop.type='unreachable'\nnetwork.mw_primary_stop.interface='loopback'\nnetwork.mw_primary_stop.target='0.0.0.0/0'\nnetwork.mw_primary_stop.table='201'\nnetwork.mw_primary_stop.metric='32767'\n"
    intents = load('multiwan_route_intents').multiwan_route_intents({'openwrt_multiwan': MODEL}, 'router', uci)
    result = load('openwrt_route_control').openwrt_route_control_plan(routes, '', uci,
        excluded_routes=intents['routes'], excluded_rules=intents['rules'])
    assert not result['extra_uci_routes']
    assert [r['target'] for r in result['extra_routes']] == ['9.9.9.9']
    assert len(result['uci_routes']) == 2


def test_controller_commands_keep_original_router_connection_under_delegation():
    import yaml
    from jinja2 import Environment
    tasks = yaml.safe_load((ROOT / 'roles/openwrt_multiwan/tasks/guarded_apply.yml').read_text())
    context = dict(inventory_hostname='router', ansible_host='127.0.0.1', ansible_port=22,
                   role_path='/collection/roles/openwrt_multiwan', openwrt_multiwan_backup_root='/backups',
                   hostvars={'router': {'ansible_host': '192.0.2.10', 'ansible_port': 2222,
                    'ansible_user': 'root', 'ansible_ssh_private_key_file': '/keys/controller'}})
    commands = [t['ansible.builtin.command']['argv'] for t in tasks if 'ansible.builtin.command' in t]
    rendered = [[Environment().from_string(arg).render(**context) for arg in argv] for argv in commands]
    backup, check = rendered
    assert backup[backup.index('--address')+1] == '192.0.2.10'
    assert backup[backup.index('--port')+1] == '2222'
    assert 'root@192.0.2.10' in check and '2222' in check
