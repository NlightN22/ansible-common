from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/openwrt/bootstrap-reverse-ssh"


def test_bootstrap_uses_existing_key_and_restricted_listener():
    content = SCRIPT.read_text()

    assert "dropbearkey -y -f" in content
    assert "dropbearkey -t" not in content
    assert 'autossh.$service_section.localhost=127.0.0.1' in content
    assert 'autossh.$service_section.localport=$target_port' in content
    assert 'autossh.$service_section.remoteport=127.0.0.1:$remote_port' in content
    assert "ExitOnForwardFailure=yes" in content
    assert "/etc/init.d/autossh enable" in content
    assert "/etc/init.d/autossh restart" in content
    assert "ServerAliveInterval=30" in content
    assert "ServerAliveCountMax=3" in content
