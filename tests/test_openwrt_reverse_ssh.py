from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_reverse_ssh_role_uses_official_autossh_and_bounded_dbclient():
    tasks = (ROOT / "roles/openwrt_reverse_ssh/tasks/main.yml").read_text()

    assert "opkg install autossh" in tasks
    assert "/etc/init.d/autossh enable" in tasks
    assert "set_option monitorport 0" in tasks
    assert "-N -T -K" in tasks
    assert "-I {{ openwrt_reverse_ssh_idle_timeout_seconds }}" in tasks
    assert "ExitOnForwardFailure=yes" in tasks
    assert "exec /usr/bin/dbclient" in tasks
    assert "while true" not in tasks
    assert "reverse_ssh_hub_lease_helper" in tasks
    assert "openwrt_reverse_ssh_lease_timeout_seconds" in tasks
    assert "kill -KILL \"$lease_pid\"" in tasks
    assert "dbclient .* -R" in tasks
    assert "lease cleanup failed" in tasks
    assert "attempting forward" in tasks


def test_reverse_ssh_role_does_not_mutate_network_or_firewall():
    tasks = (ROOT / "roles/openwrt_reverse_ssh/tasks/main.yml").read_text()

    forbidden = ("uci commit network", "uci commit firewall", "/etc/init.d/network", "/etc/init.d/firewall")
    assert not any(command in tasks for command in forbidden)


def test_reverse_ssh_hub_lease_is_allowlisted_and_owner_checked():
    helper = (ROOT / "roles/reverse_ssh_hub_lease/templates/reverse-ssh-lease.sh.j2").read_text()

    assert "listener is not authorized" in helper
    assert "sshd-session" in helper
    assert "refusing owner" in helper
    assert "kill -KILL" in helper

    dispatcher = (ROOT / "roles/reverse_ssh_hub_lease/templates/reverse-ssh-key-command.sh.j2").read_text()
    tasks = (ROOT / "roles/reverse_ssh_hub_lease/tasks/main.yml").read_text()
    assert "SSH_ORIGINAL_COMMAND" in dispatcher
    assert "command is not permitted" in dispatcher
    assert "permitlisten" in tasks
    assert "permitopen" in tasks
    assert "no_log: true" in tasks


def test_reverse_ssh_bootstrap_uses_official_autossh():
    script = (ROOT / "scripts/openwrt/bootstrap-reverse-ssh").read_text()

    assert "opkg install autossh" in script
    assert "/etc/init.d/autossh enable" in script
    assert "monitorport=0" in script
    assert "while true" not in script
    assert "start-stop-daemon" not in script
