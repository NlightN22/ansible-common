from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_reverse_ssh_role_uses_procd_lifecycle_and_unlimited_respawn():
    tasks = (ROOT / "roles/openwrt_reverse_ssh/tasks/main.yml").read_text()

    assert "USE_PROCD=1" in tasks
    assert "procd_set_param respawn 3600 5 0" in tasks
    assert "-N -T" in tasks
    assert "procd_set_param env HOME=/root" in tasks
    assert "ExitOnForwardFailure=yes" in tasks
    assert "restart" in tasks
    assert "session_lifetime_seconds" in tasks
    assert "/dev/urandom" in tasks
    assert "kill -HUP 1" not in tasks
    assert "reverse_ssh_hub_lease_helper" in tasks
    assert "lease-error" in tasks
    assert "forward-error" in tasks
    assert "status_service()" in tasks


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
