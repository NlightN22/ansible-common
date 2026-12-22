from pathlib import Path


ROOT = Path(__file__).parents[1]


def test_policy_role_preserves_unowned_appended_outbounds():
    observe = (ROOT / "roles/xp2p_openwrt_policy/tasks/observe.yml").read_text(encoding="utf-8")
    assert "rejectattr('tag', 'equalto', 'blocked')" in observe
    assert "xp2p_openwrt_policy_desired_outbounds" in observe


def test_policy_role_uses_atomic_publisher_without_global_network_reload():
    apply = (ROOT / "roles/xp2p_openwrt_policy/tasks/apply.yml").read_text(encoding="utf-8")
    assert apply.count("publish-xray-config") == 2
    assert "/etc/init.d/network" not in apply
    assert "/etc/init.d/firewall" not in apply
    assert "xp2p client service restart" not in apply


def test_policy_role_uses_independent_policy_reconciliation():
    observe = (ROOT / "roles/xp2p_openwrt_policy/tasks/observe.yml").read_text(encoding="utf-8")
    assert "xray_multi_policy_fragment_plan" in observe
    assert "xp2p_openwrt_policy_observed_managed" in observe
    assert "xp2p_openwrt_policy_observed_runtime" in observe
    assert "xp2p_openwrt_policy_observed_outbounds" in observe
    assert "--argjson" not in observe


def test_policy_role_syncs_verified_xray_assets_before_publication():
    apply = (ROOT / "roles/xp2p_openwrt_policy/tasks/apply.yml").read_text(encoding="utf-8")
    context = (ROOT / "roles/xp2p_openwrt_policy/tasks/context.yml").read_text(encoding="utf-8")

    assets = (ROOT / "roles/xp2p_openwrt_policy/tasks/assets.yml").read_text()
    main = (ROOT / "roles/xp2p_openwrt_policy/tasks/main.yml").read_text()
    assert main.index("include_tasks: assets.yml") < main.index("include_tasks: apply.yml")
    assert assets.index("tasks_from: cache") < assets.index("tasks_from: sync")
    assert "xp2p_dat_refresh_restart_service: true" in assets
    assert apply.index("xp2p client service status") < apply.index("publish-xray-config")
    assert "xp2p client service start" in apply
    assert "geoip.dat" in context
    assert "geosite.dat" in context
