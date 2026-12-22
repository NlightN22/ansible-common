"""Pure comparison and quarantine planning; no remote mutation."""
import copy
import hashlib
import json


def compare(expected, observed):
    changes = []
    for path in sorted(expected.keys() | observed.keys()):
        if path not in expected:
            status = 'unexpected'
        elif path not in observed:
            status = 'missing'
        elif expected[path] != observed[path]:
            status = 'modified'
        else:
            continue
        changes.append({'path': path, 'status': status})
    return changes


def draft(observations):
    observations = copy.deepcopy(observations)
    hosts = sorted(observations)
    common = dict(observations[hosts[0]]['artifacts'])
    for host in hosts[1:]:
        common = {p: value for p, value in common.items()
                  if observations[host]['artifacts'].get(p) == value}
    return {'openwrt_startup_policy': {
        'schema_version': 1, 'approved': False,
        'approval_reference': None,
        'common_artifacts': common,
        'hosts': {h: {'artifacts': {p: v for p, v in observations[h]['artifacts'].items()
                                   if p not in common},
                      'observed_services': observations[h]['services']}
                  for h in hosts},
        'pending_review': ['All captured artifacts require operator review.',
                           'Review ownership of every enabled route-changing service.']}}


def plan(model, host, observation):
    policy = model['openwrt_startup_policy']
    expected = policy['common_artifacts'] | policy['hosts'][host]['artifacts']
    changes = compare(expected, observation['artifacts'])
    fingerprint = hashlib.sha256(json.dumps(observation, sort_keys=True).encode()).hexdigest()
    approved = policy.get('approved') is True and bool(policy.get('approval_reference'))
    return {'host': host, 'approved': approved, 'observation_sha256': fingerprint,
            'changes': changes,
            'service_changes': compare(policy['hosts'][host]['observed_services'], observation['services']),
            'execution_enabled': False,
            'blockers': ([] if approved else ['Baseline has not been approved']) + [
                'Production quarantine is gated until backup, rollback and restore integration is validated'],
            'quarantine_strategy': {
                'unexpected': 'Preserve external evidence; deactivate launcher; move to private quarantine',
                'modified': 'Preserve artifact; restore reviewed trusted content; never delete shell lines',
                'missing': 'Report; restore only from approved verified evidence'}}
