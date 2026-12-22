"""Protect model-owned multi-WAN state in the aggregate route audit/cleanup."""
import re
import shlex
from ansible.errors import AnsibleFilterError


def multiwan_model_id(fragments, host):
    for fragment in fragments:
        router = fragment.get('openwrt_router', {})
        if router.get('id') == host:
            value = router.get('multiwan_model_id', '')
            if value and not re.fullmatch('[a-z][a-z0-9_]{0,23}', value):
                raise AnsibleFilterError('Invalid multi-WAN model reference')
            return value
    return ''


def multiwan_route_intents(document, host, collected):
    if not document:
        if re.search(r'^network\.mw_[^=]+=', collected, re.M):
            raise AnsibleFilterError('Multi-WAN UCI state has no selected model; refusing cleanup')
        return {'routes': [], 'rules': []}
    model = document['openwrt_multiwan']
    matches = [r for r in model['routers'] if r['host'] == host]
    if len(matches) != 1:
        raise AnsibleFilterError('Selected multi-WAN model must contain this router exactly once')
    router = matches[0]
    values = {}
    for line in collected.splitlines():
        if line.startswith('network.mw_') and '=' in line:
            key, value = line.split('=', 1)
            words = shlex.split(value)
            values[key] = words[0] if len(words) == 1 else ''
    routes = [{'target': 'default', 'table': 'main', 'metric': metric, 'owner': 'multiwan:' + model['id']}
              for metric in ['', '0']]
    rules = []
    allowed = {'mw_active'} | {f'mw_endpoint_{i}' for i in range(len(router.get('endpoint_routes', [])))}
    for index, uplink in enumerate(sorted(router['wan_uplinks'], key=lambda u: u['priority'])):
        uid = uplink['id']
        table = str(uplink['table'])
        allowed |= {f'mw_{uid}_probe', f'mw_{uid}_stop', f'mw_{uid}_gateway'}
        routes += [{'target': 'default', 'table': table, 'metric': metric, 'owner': 'multiwan:' + model['id']}
                   for metric in ['10', '32767']]
        gateway_section = 'network.mw_' + uid + '_gateway'
        if gateway_section in values:
            gateway = values.get('network.mw_' + uid + '_probe.gateway', '')
            if (values.get(gateway_section + '.dest') != gateway + '/32' or
                    values.get(gateway_section + '.lookup') != 'main' or
                    values.get(gateway_section + '.priority') != str(90 + index)):
                raise AnsibleFilterError('Multi-WAN gateway protection differs from its owning uplink')
            for suffix in ['', '/32']:
                rules.append({'priority': str(90 + index), 'to': gateway + suffix, 'lookup': 'main'})
        for pi, probe in enumerate(uplink['probes']):
            section = f'mw_{uid}_p{pi}'
            allowed.add(section)
            prefix = 'network.' + section
            if prefix not in values:
                continue
            expected = {'.dest': probe['address'] + '/32', '.lookup': table,
                        '.priority': str(50 + index * 10 + pi), '.in': 'loopback'}
            if any(values.get(prefix + key) != value for key, value in expected.items()):
                raise AnsibleFilterError(f'Multi-WAN rule {section} differs from its model; refusing cleanup')
            source = values.get(prefix + '.src', '')
            if not re.fullmatch(r'(\d{1,3}\.){3}\d{1,3}/32', source):
                raise AnsibleFilterError('Multi-WAN probe rule has no bounded source')
            for suffix in ['', '/32']:
                for iif in ['lo', 'loopback']:
                    rules.append({'priority': expected['.priority'], 'from': source.removesuffix('/32') + suffix,
                                  'to': probe['address'] + suffix, 'iif': iif, 'lookup': table})
    found = set(re.findall(r'^network\.(mw_[^.=]+)=', collected, re.M))
    if not found <= allowed:
        raise AnsibleFilterError('Unmodeled multi-WAN sections require an explicit ownership migration')
    routes += [{'target': r['destination'], 'table': 'main', 'owner': 'multiwan:' + model['id']}
               | {'metric': metric}
               for r in router.get('endpoint_routes', []) for metric in ['', '0']]
    return {'routes': routes, 'rules': rules}


class FilterModule:
    def filters(self):
        return {'openwrt_multiwan_model_id': multiwan_model_id,
                'openwrt_multiwan_route_intents': multiwan_route_intents}
