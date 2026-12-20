"""The compatibility installer must preserve installed packages and fail safely."""

import json
import os
from pathlib import Path
import shlex
import subprocess

from jinja2 import Environment
import yaml


ROOT = Path(__file__).resolve().parents[1]


def test_failed_download_never_executes_partial_installer(tmp_path):
    task = next(task for task in yaml.safe_load((ROOT / "roles/xp2p_package_install/tasks/bootstrap.yml").read_text())
                if task["name"] == "Bootstrap XP2P from its declared upstream installer")
    marker = tmp_path / "installer-executed"
    wget = tmp_path / "wget"
    wget.write_text(f'#!/bin/sh\nprintf "touch {marker}\\n" > "$2"\nexit 16\n')
    wget.chmod(0o755)
    environment = Environment()
    environment.filters["quote"] = shlex.quote
    script = environment.from_string(task["ansible.builtin.raw"]).render(
        xp2p_package_bootstrap_url="https://example.test/install.sh")
    result = subprocess.run(["sh", "-c", script], env=dict(os.environ, PATH=f"{tmp_path}:{os.environ['PATH']}"),
                            text=True, capture_output=True)
    assert result.returncode != 0
    assert not marker.exists()


def test_installed_package_needs_no_model_and_is_not_downloaded(tmp_path):
    directory = tmp_path / "bin"
    directory.mkdir()
    for name, body in {"opkg": "echo 'xp2p - existing'", "xp2p": "echo existing"}.items():
        executable = directory / name
        executable.write_text("#!/bin/sh\n" + body + "\n")
        executable.chmod(0o755)
    collection = tmp_path / "collections/ansible_collections/ansible_common/core"
    collection.parent.mkdir(parents=True)
    collection.symlink_to(ROOT, target_is_directory=True)
    config = tmp_path / "ansible.cfg"
    config.write_text(
        "[defaults]\nstdout_callback=default\nretry_files_enabled=False\n"
        f"collections_paths={tmp_path / 'collections'}\nlocal_tmp={tmp_path / 'ansible-local'}\n")
    playbook = tmp_path / "bootstrap.json"
    playbook.write_text(json.dumps([{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"xp2p_member_platform": "openwrt", "xp2p_package_install_method": "bootstrap",
                 "xp2p_package_bootstrap_url": "https://must-not-be-downloaded.invalid/install.sh"},
        "roles": ["ansible_common.core.xp2p_package_install"],
    }]))
    result = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", str(playbook)], cwd=tmp_path,
        env=dict(os.environ, ANSIBLE_CONFIG=str(config), PATH=f"{directory}:{os.environ['PATH']}"),
        text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "changed=0" in result.stdout
