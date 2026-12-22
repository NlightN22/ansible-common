"""Run the real route reconciliation function against isolated command fakes."""
import os
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).parents[1]


@pytest.fixture
def runner(tmp_path):
    mock = tmp_path / 'mock'
    mock.write_text(r'''#!/bin/sh
case "${0##*/}:$*" in
 uci:*network.route.interface*) echo xp2pc ;;
 uci:*network.route.table*) echo "${TABLE:-100}" ;;
 uci:*network.route.target*) echo 0.0.0.0/0 ;;
 uci:*network.route.disabled*) echo 0 ;;
 uci:*network.rule.disabled*) echo "${DISABLED:-0}" ;;
 uci:*network.rule.lookup*) echo 100 ;;
 uci:*network.rule.priority*) echo 100 ;;
 uci:*network.rule.mark*) echo 0x66/0xffffffff ;;
 uci:*network.rule.in*) echo lan ;;
 ubus:*network.interface.lan*) echo '{"l3_device":"br-lan"}' ;;
 ubus:*) echo '{"l3_device":"xp2pc"}' ;;
 ip:*address*) [ "${TUN:-up}" = up ] && echo 'inet 198.18.0.1/30' ;;
 ip:*route\ show*) echo "${ROUTE:-}" ;;
 ip:*rule\ show*) echo "${RULE:-}" ;;
 ip:*) echo "$*" >> "$CALLS" ;;
 *) exit 1 ;;
esac
''')
    mock.chmod(0o755)
    for name in ('ip', 'uci', 'ubus'):
        (tmp_path / name).symlink_to(mock)
    function = (ROOT / 'roles/openwrt_route_control/templates/intercept-route-restore.sh.j2').read_text()
    script = tmp_path / 'run'
    script.write_text('#!/bin/sh\nset -eu\nrule_section=rule route_section=route\n' + function + '\nrestore_intercept_routes\n')
    script.chmod(0o755)
    calls = tmp_path / 'calls'

    def run(**extra):
        calls.write_text('')
        env = dict(os.environ, PATH=str(tmp_path) + ':' + os.environ['PATH'], CALLS=str(calls), **extra)
        result = subprocess.run([str(script)], env=env, text=True, capture_output=True)
        return result, calls.read_text()
    return run


def test_missing_route_and_rule_are_restored_without_reload(runner):
    result, calls = runner()
    assert result.returncode == 0, result.stderr
    assert 'route replace default dev xp2pc table 100' in calls
    assert 'rule add priority 100 iif br-lan fwmark 0x66/0xffffffff table 100' in calls


def test_existing_route_and_rule_are_untouched(runner):
    result, calls = runner(ROUTE='default dev xp2pc', RULE='100: from all fwmark 0x66 lookup 100')
    assert result.returncode == 0
    assert calls == ''


def test_disabled_interception_is_never_reenabled(runner):
    result, calls = runner(DISABLED='1')
    assert result.returncode == 0
    assert 'route replace' in calls
    assert 'rule add' not in calls


@pytest.mark.parametrize('extra', [{'TUN': 'down'}, {'TABLE': '254'}, {'ROUTE': 'default dev other'}])
def test_unready_or_unowned_paths_are_not_mutated(runner, extra):
    result, calls = runner(**extra)
    assert result.returncode != 0
    assert calls == ''
