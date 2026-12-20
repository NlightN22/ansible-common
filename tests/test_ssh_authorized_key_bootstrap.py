"""Test the downloaded script through stdin, without Python on the target."""

import os
from pathlib import Path
import shutil
import subprocess

import pytest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/install-ssh-authorized-key.sh"


@pytest.fixture
def public_key(tmp_path):
    path = tmp_path / "identity"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)], check=True)
    return path.with_suffix(".pub").read_text().strip()


@pytest.fixture(params=["posix", "busybox"])
def target_shell(request, tmp_path):
    if request.param == "posix":
        return ["sh"], dict(os.environ)
    binary = shutil.which("busybox")
    if not binary:
        pytest.skip("BusyBox is not installed")
    directory = tmp_path / "busybox-bin"
    directory.mkdir()
    subprocess.run([binary, "--install", "-s", str(directory)], check=True)
    return [binary, "sh"], dict(os.environ, PATH=str(directory))


def bootstrap(target_shell, tmp_path, key, *arguments):
    shell, environment = target_shell
    return subprocess.run(
        [*shell, "-s", "--", "--key", key, *arguments],
        input=SCRIPT.read_text(), text=True, capture_output=True,
        cwd=tmp_path, env=environment, timeout=15,
    )


@pytest.mark.skipif(os.geteuid() != 0, reason="Bootstrap deliberately requires root")
def test_install_preserves_keys_and_is_idempotent(target_shell, tmp_path, public_key):
    path = tmp_path / "keys/authorized_keys"
    path.parent.mkdir()
    original = "# retained comment\nssh-ed25519 AAAAexisting existing-key"
    path.write_text(original)
    arguments = ("--platform", "linux", "--authorized-keys-path", str(path))
    first = bootstrap(target_shell, tmp_path, public_key, *arguments)
    assert first.returncode == 0, first.stderr
    content = path.read_text()
    assert content == original + "\n" + public_key + "\n"
    second = bootstrap(target_shell, tmp_path, public_key, *arguments)
    assert second.returncode == 0, second.stderr
    assert path.read_text() == content
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700


@pytest.mark.skipif(os.geteuid() != 0, reason="Bootstrap deliberately requires root")
def test_existing_restricted_key_is_preserved(target_shell, tmp_path, public_key):
    path = tmp_path / "authorized_keys"
    key_type, blob, *_ = public_key.split()
    original = f'no-port-forwarding {key_type} {blob} old-comment\n'
    path.write_text(original)
    result = bootstrap(target_shell, tmp_path, public_key, "--authorized-keys-path", str(path))
    assert result.returncode == 0, result.stderr
    assert path.read_text() == original


@pytest.mark.parametrize("platform,path", [
    ("linux", "/root/.ssh/authorized_keys"),
    ("openwrt", "/etc/dropbear/authorized_keys"),
])
def test_default_platform_path_without_writes(target_shell, tmp_path, public_key, platform, path):
    result = bootstrap(target_shell, tmp_path, public_key, "--platform", platform, "--dry-run")
    assert result.returncode == 0, result.stderr
    assert path in result.stdout


def test_multiline_input_is_rejected_before_writing(target_shell, tmp_path, public_key):
    path = tmp_path / "authorized_keys"
    result = bootstrap(target_shell, tmp_path, public_key + "\nextra", "--authorized-keys-path", str(path))
    assert result.returncode != 0
    assert not path.exists()


@pytest.mark.skipif(os.geteuid() != 0, reason="Bootstrap deliberately requires root")
def test_symlink_is_not_overwritten(target_shell, tmp_path, public_key):
    original = tmp_path / "original"
    original.write_text("existing keys\n")
    link = tmp_path / "authorized_keys"
    link.symlink_to(original)
    result = bootstrap(target_shell, tmp_path, public_key, "--authorized-keys-path", str(link))
    assert result.returncode != 0
    assert link.is_symlink()
    assert original.read_text() == "existing keys\n"
