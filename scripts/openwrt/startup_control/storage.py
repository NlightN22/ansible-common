"""Readable split models with explicit local references."""
import copy
import json
from pathlib import Path


def write_mapping(path, values):
    lines = [json.dumps(key) + ': ' + json.dumps(value, sort_keys=True)
             for key, value in values.items()]
    path.write_text('{\n' + ',\n'.join('  ' + line for line in lines) + '\n}\n')


def save_model(directory, model):
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    model = copy.deepcopy(model)
    policy = model['openwrt_startup_policy']
    write_mapping(root / 'common.json', policy.pop('common_artifacts'))
    policy['common_file'] = 'common.json'
    hosts = policy.pop('hosts')
    policy['host_files'] = {}
    for host, value in hosts.items():
        if Path(host).name != host or host in ('.', '..'):
            raise ValueError('Invalid host identity')
        filename = host + '.json'
        # Keep one artifact per line; captures contain no raw script content.
        artifacts = value.pop('artifacts')
        write_mapping(root / filename, {'observed_services': value['observed_services'], **artifacts})
        policy['host_files'][host] = filename
    (root / 'policy.json').write_text(json.dumps(model, indent=2) + '\n')


def load_model(filename):
    path = Path(filename)
    model = json.loads(path.read_text())
    policy = model['openwrt_startup_policy']
    def read(reference):
        if Path(reference).name != reference:
            raise ValueError('Model references must be sibling filenames')
        return json.loads((path.parent / reference).read_text())
    policy['common_artifacts'] = read(policy['common_file'])
    policy['hosts'] = {}
    for host, reference in policy['host_files'].items():
        data = read(reference)
        services = data.pop('observed_services')
        policy['hosts'][host] = {'observed_services': services, 'artifacts': data}
    return model
