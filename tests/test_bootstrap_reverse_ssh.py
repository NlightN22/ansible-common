from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/openwrt/bootstrap-reverse-ssh"


def test_bootstrap_uses_existing_key_and_restricted_listener():
    content = SCRIPT.read_text()

    assert "dropbearkey -y -f" in content
    assert "dropbearkey -t" not in content
    assert '127.0.0.1:${remote_port}:127.0.0.1:${target_port}' in content
    assert "ExitOnForwardFailure=yes" in content
    assert "start-stop-daemon -S -b" in content
    assert "sleep 5" in content
