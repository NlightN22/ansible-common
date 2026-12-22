"""Read-only remote collection; private evidence never enters the repository."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile

REMOTE = r'''
set -eu
command -v tar >/dev/null
command -v ubus >/dev/null
services="$(ubus call service list)"
processes="$(for p in /proc/[0-9]*/status; do
  [ -r "$p" ] || continue
  awk '/^Name:/ {name=$2} /^Pid:/ {pid=$2} /^PPid:/ {ppid=$2} END {if(pid) print pid "\t" ppid "\t" name}' "$p" 2>/dev/null || :
done)"
jq -Mcn --argjson services "$services" --arg processes "$processes" '{services:$services,processes:$processes}'
printf '\nSTARTUP_ARCHIVE_V1\n'
set --
for p in /etc/inittab /etc/rc.common /etc/preinit /lib/preinit /etc/hotplug.json /etc/hotplug-preinit.json /etc/profile /etc/profile.d /etc/init.d /etc/rc.d /etc/hotplug.d /etc/rc.button /etc/rc.local /etc/crontabs /etc/crontab /etc/cron.d /etc/periodic /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/uci-defaults; do
  if [ -e "$p" ] || [ -L "$p" ]; then set -- "$@" "${p#/}"; fi
done
tar -C / -cf - "$@"
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


def summarize(archive, services):
    artifacts = {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as stream:
        for entry in stream:
            name = entry.name.removeprefix('./').rstrip('/')
            if (not name.startswith(('etc/', 'lib/preinit/')) and name != 'lib/preinit') or '..' in Path(name).parts:
                raise ValueError('Unsafe archive path')
            if entry.isdir():
                continue
            item = {'mode': oct(entry.mode), 'uid': entry.uid, 'gid': entry.gid}
            if entry.issym():
                item.update(kind='symlink', target=entry.linkname)
            elif entry.isfile():
                content = stream.extractfile(entry).read()
                item.update(kind='file', sha256=digest(content), size=len(content))
                if name.startswith(('etc/crontabs/', 'etc/cron.d/')) or name == 'etc/crontab':
                    item['active_lines'] = [
                        {'line': n, 'sha256': digest(line.strip())}
                        for n, line in enumerate(content.splitlines(), 1)
                        if line.strip() and not line.lstrip().startswith(b'#')
                    ]
            else:
                item.update(kind='unsupported')
            path = '/' + name
            if path in artifacts:
                raise ValueError('Duplicate archive path')
            artifacts[path] = item
    running = {}
    for name, service in services.items():
        instances = service.get('instances', {})
        running[name] = {'running': any(i.get('running', False) for i in instances.values()),
                         'instances': len(instances)}
    return {'artifacts': dict(sorted(artifacts.items())), 'services': dict(sorted(running.items()))}


def collect(host, address, directory, *, key, user="root", port=22):
    directory = Path(directory) / host
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    result = subprocess.run(
        ['ssh', '-i', key, '-p', str(port), '-o', 'BatchMode=yes',
         '-o', 'ConnectTimeout=15', user + '@' + address, 'sh -s'],
        input=REMOTE.encode(), capture_output=True, timeout=120, check=True)
    metadata, archive = result.stdout.split(b'\nSTARTUP_ARCHIVE_V1\n', 1)
    metadata_object = json.loads(metadata)
    services = metadata_object['services']
    for name, data in [('services.json', metadata), ('startup.tar', archive)]:
        descriptor = os.open(directory / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, 'wb') as target:
            target.write(data)
    summary = summarize(archive, services)
    summary['processes'] = [dict(zip(('pid', 'ppid', 'name'), line.split('\t', 2)))
                            for line in metadata_object['processes'].splitlines()]
    summary['evidence'] = {'archive_sha256': digest(archive), 'services_sha256': digest(metadata)}
    (directory / 'observation.json').write_text(json.dumps(summary, indent=2) + '\n')
    os.chmod(directory / 'observation.json', 0o600)
    return summary
