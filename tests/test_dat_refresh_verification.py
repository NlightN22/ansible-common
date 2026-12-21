"""An unchanged, upstream-verified DAT must remain fresh between weekly runs."""

import hashlib
import os
from pathlib import Path
import subprocess
import time

import jinja2
import yaml


TASKS = Path(__file__).parents[1] / "roles/xp2p_openwrt_dat_refresh/tasks/sync.yml"


def verification_script(tmp_path, expected_hash):
    task = next(t for t in yaml.safe_load(TASKS.read_text()) if t["name"].startswith("Record successful upstream"))
    return jinja2.Environment(undefined=jinja2.StrictUndefined).from_string(task["ansible.builtin.raw"]).render(
        xp2p_dat_refresh_model={"remote_dat_dir": str(tmp_path)}, item={"name": "test.dat"},
        xp2p_dat_refresh_local_dat_sync={"results": [{"stat": {"checksum": expected_hash}}]},
        xp2p_dat_refresh_dat_index=0,
    )


def test_unchanged_dat_gets_a_new_verified_timestamp(tmp_path):
    file = tmp_path / "test.dat"
    file.write_bytes(b"upstream content")
    old = time.time() - 14 * 86400
    os.utime(file, (old, old))
    checksum = hashlib.sha256(file.read_bytes()).hexdigest()
    subprocess.run(["sh", "-c", verification_script(tmp_path, checksum)], check=True, capture_output=True)
    assert file.stat().st_mtime > old + 13 * 86400
    assert hashlib.sha256(file.read_bytes()).hexdigest() == checksum


def test_invalid_dat_is_not_marked_fresh(tmp_path):
    file = tmp_path / "test.dat"
    file.write_bytes(b"unverified content")
    old = time.time() - 20 * 86400
    os.utime(file, (old, old))
    result = subprocess.run(["sh", "-c", verification_script(tmp_path, "0" * 64)], capture_output=True)
    assert result.returncode != 0
    assert abs(file.stat().st_mtime - old) < 1


def test_remote_download_stages_before_verified_atomic_promotion():
    tasks = yaml.safe_load(TASKS.read_text(encoding="utf-8"))
    download = next(task for task in tasks if task["name"].startswith("Download changed"))
    promote = next(task for task in tasks if task["name"].startswith("Verify staged"))

    assert "xp2p_dat_refresh_transfer_mode == 'remote_download'" in download["when"]
    assert "command -v curl" in download["ansible.builtin.raw"]
    assert "--max-time" in download["ansible.builtin.raw"]
    assert "--continue-at -" in download["ansible.builtin.raw"]
    assert "--retry-all-errors" in download["ansible.builtin.raw"]
    assert "staged_ok=true" in download["ansible.builtin.raw"]
    assert ".ansible-staging" in download["ansible.builtin.raw"]
    assert "sha256sum -c" in promote["ansible.builtin.raw"]
    assert "mv -f" in promote["ansible.builtin.raw"]
