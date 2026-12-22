"""Validate multi-WAN intent and resolve netifd runtime identities."""
from copy import deepcopy
from ipaddress import IPv4Address, IPv4Network
import re
from urllib.parse import urlsplit

from ansible.errors import AnsibleFilterError


def require(condition, message):
    if not condition:
        raise AnsibleFilterError(message)


def identifier(value):
    require(isinstance(value, str) and re.fullmatch(r'[a-z][a-z0-9_]{0,23}', value),
            'Identifiers must be short lowercase UCI-safe names')
    return value


def integer(value, low, high):
    require(isinstance(value, int) and not isinstance(value, bool) and low <= value <= high,
            f'Expected integer in {low}..{high}')
    return value


def ipv4(value, public=False):
    address = IPv4Address(value)
    require(not public or address.is_global, 'Probe destinations must be public IPv4')
    return str(address)


def multiwan_plan(model, host, observed):
    try:
        return _plan(model, host, observed)
    except (ValueError, TypeError, KeyError, StopIteration) as error:
        raise AnsibleFilterError(f'Invalid multi-WAN model/runtime: {error}') from error


def _plan(model, host, observed):
    plan = deepcopy(model)
    identifier(plan['id'])
    require(plan.get('mode', 'failover') == 'failover', 'Only failover mode is implemented')
    routers = plan['routers']
    require(len({r['host'] for r in routers}) == len(routers), 'Duplicate router hosts')
    router = deepcopy(next(r for r in routers if r['host'] == host))
    router['id'] = plan['id']
    router['failback'] = router.get('failback', 'automatic')
    require(router['failback'] in ('automatic', 'manual'), 'Invalid failback mode')
    for key, default, low, high in [('interval_seconds', 5, 1, 60),
                                  ('dead_after_failures', 3, 1, 20),
                                  ('restore_after_successes', 6, 1, 60),
                                  ('failback_hold_seconds', 60, 60, 3600),
                                  ('transition_grace_seconds', 45, 5, 120)]:
        router[key] = integer(router.get(key, default), low, high)
    interfaces = {i['interface']: i for i in observed['interfaces']['interface']}
    uplinks = sorted(router['wan_uplinks'], key=lambda u: u['priority'])
    require(2 <= len(uplinks) <= 4, 'Declare two to four uplinks')
    require(len({u['id'] for u in uplinks}) == len(uplinks), 'Duplicate uplink ids')
    require(len({u['priority'] for u in uplinks}) == len(uplinks), 'Duplicate uplink priorities')
    require(len({u['table'] for u in uplinks}) == len(uplinks), 'Duplicate probe tables')
    selectors = set()
    network = observed.get('network', '')
    allowed_sections = {'mw_active'} | {f'mw_endpoint_{i}' for i in range(len(router.get('endpoint_routes', [])))}
    for uplink in uplinks:
        uid = identifier(uplink['id'])
        allowed_sections |= {f'mw_{uid}_probe', f'mw_{uid}_stop', f'mw_{uid}_gateway'}
        allowed_sections |= {f'mw_{uid}_p{i}' for i in range(len(uplink['probes']))}
    found = set(re.findall(r'^network\.(mw_[^.=]+)=', network, re.M))
    require(found <= allowed_sections, 'Stale multi-WAN UCI sections require explicit reconciliation')
    for index, uplink in enumerate(uplinks):
        identifier(uplink['id']); identifier(uplink['interface'])
        integer(uplink['priority'], 1, 999)
        uplink['table'] = integer(uplink['table'], 200, 249)
        if re.search(r'\btable ' + str(uplink['table']) + r'\b', observed.get('routes', '')):
            require(f'network.mw_{uplink["id"]}_probe=route' in network, 'Probe table already has another owner')
        uplink['gateway_rule_priority'] = 90 + index
        if re.search(r'^' + str(90 + index) + r':', observed.get('rules', ''), re.M):
            require(f'network.mw_{uplink["id"]}_gateway=rule' in network, 'Gateway rule priority already has another owner')
        for pi in range(len(uplink['probes'])):
            if re.search(r'^' + str(50 + index * 10 + pi) + r':', observed.get('rules', ''), re.M):
                require(f'network.mw_{uplink["id"]}_p{pi}=rule' in network, 'Probe priority already has another owner')
        live = interfaces.get(uplink['interface'], {})
        uplink['up'] = live.get('up', True)
        uplink['device'] = live.get('l3_device', live.get('device', ''))
        require(re.fullmatch(r'[A-Za-z0-9_.:-]+', uplink['device']) is not None,
                'Uplink requires an observed netifd L3 device')
        addresses = live.get('ipv4-address', [])
        require(addresses, 'Uplink needs an IPv4 address before bootstrap')
        uplink['source'] = ipv4(uplink.get('source', addresses[0]['address']))
        require(uplink['source'] in [a['address'] for a in addresses], 'Source must belong to interface')
        uplink['gateway_from_netifd'] = not bool(uplink.get('via'))
        gateway = uplink.get('via') or next((r['nexthop'] for r in live.get('route', [])
                                           if r.get('target') == '0.0.0.0' and r.get('mask') == 0), '')
        require(gateway, 'Declare via when netifd has no default gateway')
        uplink['via'] = ipv4(gateway)
        require(uplink['via'] != uplink['source'], 'Gateway cannot be the router itself')
        require(any(IPv4Address(gateway) in IPv4Network(f"{a['address']}/{a['mask']}", strict=False)
                    for a in addresses) or live.get('proto') == 'pppoe', 'Gateway is not on-link')
        probes = uplink['probes']
        require(3 <= len(probes) <= 5, 'Each uplink needs three to five probes')
        require(len({urlsplit(p['url']).hostname for p in probes}) == len(probes),
                'Probe services must use distinct hostnames')
        policy = uplink.setdefault('probe_policy', {})
        policy['required_successes'] = integer(policy.get('required_successes', 2), 1, len(probes) - 1)
        policy['timeout_seconds'] = integer(policy.get('timeout_seconds', 3), 1, 10)
        for pi, probe in enumerate(probes):
            identifier(probe['id'])
            url = urlsplit(probe['url'])
            require(url.scheme in ('http', 'https') and url.hostname and not url.username and not url.password,
                    'Probe must be an HTTP(S) URL without credentials')
            require(not re.search(r'[\s\x00-\x1f]', probe['url']), 'Invalid probe URL')
            probe['address'] = ipv4(probe['address'], public=True)
            probe['host'] = url.hostname
            probe['port'] = url.port or (443 if url.scheme == 'https' else 80)
            statuses = probe['expected_status']
            if isinstance(statuses, int): statuses = [statuses]
            require(isinstance(statuses, list) and 1 <= len(statuses) <= 5, 'Declare bounded expected HTTP statuses')
            probe['expected_statuses'] = [integer(status, 100, 599) for status in statuses]
            probe['rule_priority'] = 50 + index * 10 + pi
            selector = (uplink['source'], probe['address'])
            require(selector not in selectors, 'Probe source/destination selectors must be unique')
            selectors.add(selector)
            if probe.get('expected_public_ip'):
                ipv4(probe['expected_public_ip'], public=True)
    router['wan_uplinks'] = uplinks
    for route in router.setdefault('endpoint_routes', []):
        route['destination'] = str(IPv4Network(route['destination'], strict=True))
        require(IPv4Network(route['destination']).prefixlen == 32, 'Endpoint routes must be /32')
        require(route.get('policy') in ('follow_active', 'pinned_uplink'), 'Route policy must be explicit')
        require(route.get('failure', 'unreachable') == 'unreachable', 'Pinned routes fail closed')
        if route['policy'] == 'pinned_uplink':
            require(route['uplink'] in {u['id'] for u in uplinks}, 'Unknown pinned uplink')
        require(route['destination'].split('/')[0] not in {p['address'] for u in uplinks for p in u['probes']},
                'Probe and endpoint destinations must not overlap')
    require(len({r['destination'] for r in router['endpoint_routes']}) == len(router['endpoint_routes']),
            'Duplicate endpoint destinations')
    return router


class FilterModule:
    def filters(self):
        return {'openwrt_multiwan_plan': multiwan_plan}
