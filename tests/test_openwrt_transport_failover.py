from pathlib import Path
import json
import shutil
import subprocess


ROOT = Path(__file__).parents[1]
FAILOVER_TEMPLATE = (
    ROOT / "roles/openwrt_transport_failover/templates/openwrt-transport-failover.sh.j2"
).read_text(encoding="utf-8")
ROUTE_CONTROL_TEMPLATE = (
    ROOT / "roles/openwrt_route_control/templates/openwrt-route-control-runtime.sh.j2"
).read_text(encoding="utf-8")
HEALTH_TASKS = (
    ROOT / "roles/transport_health/tasks/candidate.yml"
).read_text(encoding="utf-8")
INTERCEPT_APPLY_TASKS = (
    ROOT / "roles/three_x_ui_openwrt_routing/tasks/intercept_apply.yml"
).read_text(encoding="utf-8")
INTERCEPT_HEALTHCHECK_TASKS = (
    ROOT / "roles/three_x_ui_openwrt_routing/tasks/healthcheck.yml"
).read_text(encoding="utf-8")
ROLLBACK_TASKS = (
    ROOT / "roles/openwrt_rollback/tasks/main.yml"
).read_text(encoding="utf-8")


def test_failover_delegates_runtime_dataplane_changes_to_route_control():
    assert "route_control_helper='" in FAILOVER_TEMPLATE
    assert 'replace-xray-outbound "$routing_file"' in FAILOVER_TEMPLATE
    assert 'set-intercept disabled' in FAILOVER_TEMPLATE
    assert 'set-intercept enabled' in FAILOVER_TEMPLATE
    assert 'set-route-interface "$selected_interface"' in FAILOVER_TEMPLATE
    assert 'uci commit network' not in FAILOVER_TEMPLATE
    assert '/etc/init.d/network reload' not in FAILOVER_TEMPLATE


def test_failover_lock_is_outside_xp2p_watched_config_directory():
    assert 'lock_dir="/var/run/${instance_name}.lock"' in FAILOVER_TEMPLATE
    assert 'lock_dir="${state_file}.lock"' not in FAILOVER_TEMPLATE
    assert 'state_file: "/var/lib/openwrt-transport-failover/' in (
        ROOT / "roles/openwrt_transport_failover/tasks/context.yml"
    ).read_text(encoding="utf-8")
    assert 'Remove obsolete failover runtime state from the XP2P watched config directory' in (
        ROOT / "roles/openwrt_transport_failover/tasks/main.yml"
    ).read_text(encoding="utf-8")


def test_route_control_runtime_helper_owns_runtime_mutations():
    assert "uci commit network" in ROUTE_CONTROL_TEMPLATE
    assert "replace-xray-outbound)" in ROUTE_CONTROL_TEMPLATE
    assert "replace-xray-policy-outbound)" in ROUTE_CONTROL_TEMPLATE
    assert 'rule_tag="secure-policy-${policy_id}"' in ROUTE_CONTROL_TEMPLATE
    assert ROUTE_CONTROL_TEMPLATE.count("publish-xray-config)") == 1
    assert '((.outbounds? | type) == "array")' in ROUTE_CONTROL_TEMPLATE
    assert ".rules |= map(" in ROUTE_CONTROL_TEMPLATE


def test_transport_health_requires_specific_wireguard_peer():
    assert "endpoint.peer_public_key" in HEALTH_TASKS
    assert 'latest-handshakes "$peer_public_key"' in HEALTH_TASKS


def test_anthropic_wan_guard_does_not_depend_on_packet_mark():
    assert 'uci -q delete "firewall.${rule_name}.mark"' in INTERCEPT_APPLY_TASKS
    assert 'dest_ip="$cidr" target=REJECT enabled=1' in INTERCEPT_APPLY_TASKS
    assert 'test -z "$(uci -q get "firewall.${rule_name}.mark"' in INTERCEPT_HEALTHCHECK_TASKS
    assert "WAN_EGRESS_GUARD_MARK_CONDITION_PRESENT" in INTERCEPT_HEALTHCHECK_TASKS
    assert "position=chain-pre chain=forward" in INTERCEPT_APPLY_TASKS
    assert "ip daddr %s counter reject" in INTERCEPT_APPLY_TASKS
    assert 'openwrt_router.uplinks | selectattr("active") | map(attribute="interface") | first' in INTERCEPT_APPLY_TASKS
    assert "early_guard" in INTERCEPT_HEALTHCHECK_TASKS
    assert "reject with icmpx admin-prohibited" in INTERCEPT_HEALTHCHECK_TASKS
    assert "reject with icmpx type admin-prohibited" not in INTERCEPT_HEALTHCHECK_TASKS
    assert 'guard_line" -lt "$established_line' in INTERCEPT_HEALTHCHECK_TASKS


def test_openwrt_rollback_removes_files_that_were_absent_before_apply():
    assert 'absent_marker="${backup}.absent"' in ROLLBACK_TASKS
    assert 'removed $target because it was absent before apply' in ROLLBACK_TASKS


def test_three_x_ui_dat_refresh_can_be_skipped_during_narrow_routing_rollout():
    apply_tasks = (
        ROOT / "roles/three_x_ui_openwrt_routing/tasks/apply.yml"
    ).read_text(encoding="utf-8")
    sync_task = apply_tasks.split("- name: Sync 3x-ui OpenWrt routing dat files", 1)[1]
    assert "openwrt_dat_sync" in sync_task.split("- name:", 1)[0]


def test_terminal_direct_is_wan_fallback_not_active_xray_outbound(tmp_path):
    jq = shutil.which("jq")
    if jq is None:
        raise AssertionError("jq is required for the routing resolver regression test")

    routing_file = tmp_path / "routing.json"
    routing_file.write_text(
        json.dumps(
            {
                "rules": [
                    {"domain": ["geosite:category-ads-all"], "outboundTag": "block"},
                    {"ip": ["1.1.1.1/32"], "outboundTag": "proxy-dcpkt2-ddns-net"},
                    {"network": "tcp,udp", "outboundTag": "direct"},
                ]
            }
        ),
        encoding="utf-8",
    )
    resolver = (
        "[.rules[]?.outboundTag? as $tag | "
        "select($tag != null and ($candidates | index($tag)) != null) | $tag] "
        "| if length > 0 then .[0] else \"\" end"
    )
    result = subprocess.run(
        [
            jq,
            "-r",
            "--argjson",
            "candidates",
            '["proxy-dcpkt2-ddns-net", "proxy-ex4-ddns-net"]',
            resolver,
            str(routing_file),
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    assert result.stdout.strip() == "proxy-dcpkt2-ddns-net"
    assert ".rules[-1].outboundTag as $tag |\n    if ($tag != null and ($candidates" not in FAILOVER_TEMPLATE
    assert "routing_wan_fallback" in FAILOVER_TEMPLATE
    assert "active_xray_outbound" in FAILOVER_TEMPLATE
