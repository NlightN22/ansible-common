"""Exercise service-limit reconciliation without a router or service restart."""

from pathlib import Path
import subprocess

from jinja2 import Environment
import yaml


TASKS = Path(__file__).resolve().parents[1] / "roles/openwrt_common/tasks/service.yml"


def reconcile(path, limit):
    tasks = yaml.safe_load(TASKS.read_text())
    script = next(task["ansible.builtin.raw"] for task in tasks if task["name"] == "Reconcile OpenWrt service file descriptor limit")
    environment = Environment()
    import shlex
    environment.filters["quote"] = shlex.quote
    rendered = environment.from_string(script).render(
        openwrt_service_definition_path=str(path), openwrt_service_nofile_limit=limit,
    )
    return subprocess.run(["sh", "-c", rendered], text=True, capture_output=True)


def test_limit_changes_replace_old_entries_without_duplicates(tmp_path):
    path = tmp_path / "procd-service.sh"
    path.write_text('#!/bin/sh\nprocd_set_param command /usr/bin/example\n'
                    'procd_set_param limits nofile="4096 4096"\n'
                    'procd_set_param limits nofile="4096 4096"\n')
    result = reconcile(path, 8192)
    assert result.returncode == 0, result.stderr
    assert "changed=true" in result.stdout
    assert path.read_text().count("nofile=") == 1
    assert 'nofile="8192 8192"' in path.read_text()
    before = path.stat().st_mtime_ns
    result = reconcile(path, 8192)
    assert result.returncode == 0, result.stderr
    assert "changed=false" in result.stdout
    assert path.stat().st_mtime_ns == before
    assert reconcile(path, 4096).returncode == 0
    assert path.read_text().count("nofile=") == 1
    assert 'nofile="4096 4096"' in path.read_text()


def test_unsupported_service_definition_is_left_intact(tmp_path):
    path = tmp_path / "service.sh"
    original = '#!/bin/sh\nprocd_set_param limits nofile="8192 8192"\n'
    path.write_text(original)
    assert reconcile(path, 4096).returncode != 0
    assert path.read_text() == original


def test_combined_limit_arguments_are_not_silently_dropped(tmp_path):
    path = tmp_path / "service.sh"
    original = '#!/bin/sh\nprocd_set_param command example\nprocd_set_param limits nofile="8192 8192" core="0 0"\n'
    path.write_text(original)
    assert reconcile(path, 4096).returncode != 0
    assert path.read_text() == original
