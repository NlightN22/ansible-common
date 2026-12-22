"""Exercise the platform owner against stateful UCI/ip mocks."""
import json
import subprocess
import pytest
from test_openwrt_multiwan import ROOT, MODEL, OBSERVED, load


def runtime_env(tmp_path):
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
 if args[1]=='rule':
  rule_file=root/'rules.json';rules=json.loads(rule_file.read_text()) if rule_file.exists() else {}
  pref=args[args.index('priority')+1];rows=rules.get(pref,[])
  if args[2]=='show':
   for row in rows:print(pref+': '+row)
  else:
   src=args[args.index('from')+1].removesuffix('/32') if 'from' in args else 'all'
   dst=args[args.index('to')+1].removesuffix('/32');lookup=args[args.index('lookup')+1]
   iif=' iif '+args[args.index('iif')+1] if 'iif' in args else ''
   rule='from '+src+' to '+dst+iif+' lookup '+lookup
   if args[2]=='add':rows.append(rule)
   elif rule in rows:rows.remove(rule)
   rules[pref]=rows;rule_file.write_text(json.dumps(rules))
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
    return run


def test_route_owner_audit_is_read_only_and_selected_routes_are_reconstructable(tmp_path):
    run = runtime_env(tmp_path)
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


def test_duplicate_netifd_rules_are_pruned_without_changing_other_priorities(tmp_path):
    run = runtime_env(tmp_path)
    run('select', 'primary')
    path = tmp_path / 'rules.json';rules = json.loads(path.read_text())
    rules['50'].append(rules['50'][0]);rules['90'].append(rules['90'][0])
    rules['200'] = ['from all to 10.0.0.0/8 lookup 100']
    path.write_text(json.dumps(rules))
    assert 'changed=true' in run('audit', 'primary')
    run('probes')
    rules = json.loads(path.read_text())
    assert len(rules['50']) == len(rules['90']) == 1
    assert rules['200'] == ['from all to 10.0.0.0/8 lookup 100']
    before = (tmp_path / 'ip.log').read_text()
    run('select', 'primary')
    assert (tmp_path / 'ip.log').read_text() == before


def test_foreign_rule_at_owned_priority_is_preserved_and_reported(tmp_path):
    run = runtime_env(tmp_path)
    run('select', 'primary')
    path = tmp_path / 'rules.json';rules = json.loads(path.read_text())
    foreign = 'from all to 9.9.9.9 lookup 100'
    rules['50'].append(foreign);path.write_text(json.dumps(rules))
    before = (tmp_path / 'ip.log').read_text()
    with pytest.raises(subprocess.CalledProcessError):run('probes')
    assert foreign in json.loads(path.read_text())['50']
    assert (tmp_path / 'ip.log').read_text() == before
