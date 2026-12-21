from pathlib import Path


TASKS = (Path(__file__).parents[1] / "roles/xp2p_openwrt_underlay/tasks/main.yml").read_text(encoding="utf-8")


def test_underlay_is_persistent_and_uses_targeted_live_rules():
    assert 'uci set "network.${section}=rule"' in TASKS
    assert "ip -4 rule add priority" in TASKS
    assert "uci commit network" in TASKS
    assert "/etc/init.d/network" not in TASKS
    assert "/etc/init.d/firewall" not in TASKS


def test_underlay_refuses_unrelated_priority_owners():
    assert "is owned by an unrelated rule" in TASKS


def test_underlay_does_not_duplicate_a_rule_when_uci_commit_activates_it():
    assert 'if [ "$uci_changed" = false ]; then' in TASKS
    assert 'while [ "$count" -gt 1 ]; do' in TASKS
    assert 'ip -4 rule del priority' in TASKS
    assert "'uci_changed=true' in" in TASKS


def test_underlay_rules_match_router_originated_traffic_only():
    assert 'uci set "network.${section}.in=loopback"' in TASKS
    assert 'iif lo lookup' in TASKS
    assert '(iif lo )?lookup' in TASKS
