# OpenWrt drift detection

`ansible_common.core.openwrt_drift` is read-only. For each router with
`reconciliation.enabled` it renders the expected state on the control node,
collects the router state in one SSH session and lists every difference.
Routers are read in parallel (`-f`). An uncommitted `models/` checkout is
reported in the output.

```bash
ansible-playbook -f 9 -i inventory/prod playbooks/openwrt/drift.yml -e target_group=<group>
```

The exit code is non-zero only when a router could not be compared; drift itself
is reported, not failed.

Compared: transport failover, WireGuard endpoint failover and route-control
helper scripts (checksum and mode), their services, interception UCI sections,
WAN deny rules and guard files, the Xray routing fragment (managed and runtime),
LAN DNS, and retired artifacts.

Not compared: DAT file content and freshness, routes owned by
`openwrt_route_control`, live nftables sets, egress probes.

The interception UCI intent in `plugins/filter/openwrt_drift.py` mirrors the
shell in `three_x_ui_openwrt_routing/tasks/intercept_apply.yml`; change both.

`-e openwrt_reconcile_only_on_drift=true` makes `openwrt_reconcile` run the same
comparison first and leave a router with no drift untouched. A router with any
drift still gets the full reconcile, and items listed as not compared are not
repaired on routers that show no drift.
