# Model-driven OpenWrt multi-WAN

This is an IPv4 failover capability below XP2P and WireGuard. A consumer owns
one model and a thin import of `ansible_common.core.openwrt_multiwan` with
`openwrt_multiwan_model_file`. The playbook requires `target_group`, resolves
that OpenWrt scope, and applies serially. The default operation is read-only
`audit`. The environment's router model references `multiwan_model_id` for
aggregate route ownership; keep existing primary-uplink bootstrap metadata
until other platform workflows have migrated.

## Model

One root object, `openwrt_multiwan`, with `id`, `mode: failover`, and `routers`.
Each router has `host`, `wan_uplinks`, optional `endpoint_routes`, and:

- `failback: automatic|manual` (default automatic);
- `interval_seconds: 5`, `dead_after_failures: 3`,
  `restore_after_successes: 6`, `failback_hold_seconds: 60`;
- `transition_grace_seconds: 45`, optional `overlay_coordination: true` to
  adopt the existing generic XP2P failover role during activation.

Each uplink declares a unique `id`, logical netifd `interface`, `priority`,
probe `table` (200-249), and at least three HTTP(S) probes with distinct hosts.
An optional `via` supports a downstream gateway on LAN. Otherwise netifd
supplies the gateway, device and source; the runtime resolves them each cycle.
Interfaces must exist and have IPv4 addresses before bootstrap. This supports
PPPoE, DHCP/static, modem and STA interfaces already managed by netifd; this
capability does not provision Wi-Fi credentials, modem devices or PPP accounts.

`probe_policy` declares `required_successes` (default 2, less than probe count)
and `timeout_seconds` (default 3). Each probe requires `id`, `url`, a validated
public IPv4 `address`, and `expected_status` (one code or a bounded list); optional `expected_public_ip`
compares a plain-text echo response exactly. No redirects are followed. The
consumer is responsible for validating and refreshing pinned probe addresses.

```yaml
openwrt_multiwan:
  id: management
  mode: failover
  routers:
    - host: branch-router
      wan_uplinks:
        - id: primary
          interface: wan
          priority: 10
          table: 201
          probes: [] # Populate >=3 distinct real HTTP(S) services.
        - id: backup
          interface: wwan
          priority: 20
          table: 202
          probes: [] # Same services are allowed with different source selectors.
      endpoint_routes:
        - destination: 192.0.2.10/32
          policy: follow_active
        - destination: 198.51.100.10/32
          policy: pinned_uplink
          uplink: primary
          failure: unreachable
```

The example deliberately has no real probe endpoints and is not deployable.
Both probes and endpoints are consumer-owned. Route policies must be explicit.
Pinned routes remain specific to their uplink and never fall back to another
provider. Only direct-underlay endpoint routes are declared here; existing
WG-over-XP2P routes retain their model/domain ownership.

## Isolation and ownership

The selector measures health and decides; `scripts/openwrt/route-control/multiwan`
is the platform route owner. It writes named UCI network route/rule sections
and mirrors them to runtime, without table flushes, firewall edits or network
restarts. Activation performs one guarded detached netifd reload; ordinary
health cycles and WAN transitions do not reload networking. Probe table defaults use the chosen gateway with an unreachable
fallback. Exact source/destination rules with `iif lo` precede endpoint-main
exceptions. Provider-gateway rules at priorities 90-93 protect required
underlay destinations from LAN marking as well. Curl binds to the source, disables proxies, and uses --resolve to
preserve TLS SNI without depending on active-WAN DNS. Device/source binding
alone is insufficient for an alternate LAN gateway.

The active main route and modeled endpoint /32s are reconciled together. The
netifd default metric is raised to 1000 plus its uplink priority for directly
managed WANs; the selected route uses metric 0. Existing endpoint routes at metric 0 are explicitly
adopted only for destinations declared in the model. It never captures LAN
traffic or changes fwmark 0x66 / table 100. Public application proxy requirements
and corporate split DNS are preserved.

The aggregate route audit loads `multiwan_model_id` and protects model-owned
routes and exact probe selectors. Missing models, unknown sections or changed
selectors fail closed before generic cleanup. Dedicated multi-WAN healthcheck
verifies the active service and quorum. Existing unrelated route-model drift
can still fail a wider audit and is not silently repaired by this workflow.

State/counters use /var/run/openwrt-multiwan and monotonic uptime. Missing state
at boot requires a successful probe round before activation. All links dead
selects an unreachable main route; the independent probe paths remain usable
for recovery. Changing addresses/gateways is reconciled from netifd each cycle.
Selectors require distinct sources for identical probe destinations; configure
different destinations if multiple gateways share the same source address.
IPv6, load balancing, sticky-session policies, automatic probe DNS refresh and
source-based provider DNS selection are not implemented. Keep existing DNS
reachable over both uplinks or declare explicit pinned DNS endpoint routes.

## Overlay cooperation

The optional helper `/usr/libexec/openwrt-underlay-recovering` reads a bounded
transition deadline. Generic transport failover and multi-policy XP2P skip new
decisions during that window; the controller does not extend it on every failed
round. After it expires, existing policy candidates apply, including an
explicitly permitted wan_direct. Policies without direct fallback never gain
one. An already selected permitted direct path is retained during the window.

TCP connections do not migrate transparently across public addresses. XP2P,
WireGuard and autossh retain their supervisors/keepalives and reconnect through
the new route. No conntrack flush or blanket service restart is performed.
Automatic failback changes route preference after stable recovery; existing
sessions are not promised to return without reconnecting. Verify actual egress
and management logins, not only a listening port.

## Workflow and rollback

```sh
ansible-playbook ansible_common.core.openwrt_multiwan -e target_group=branch-router -e openwrt_multiwan_model_file=MODEL
ansible-playbook ansible_common.core.openwrt_multiwan -e target_group=branch-router -e openwrt_multiwan_model_file=MODEL -e openwrt_multiwan_operation=bootstrap -e openwrt_multiwan_apply_confirmed=true
ansible-playbook ansible_common.core.openwrt_multiwan -e target_group=branch-router -e openwrt_multiwan_model_file=MODEL -e openwrt_multiwan_operation=apply -e openwrt_multiwan_apply_confirmed=true
```

Bootstrap installs only probe routes/rules and shared artifacts, proves both
quorums, and leaves the active default/controller unchanged. Apply additionally
adopts overlay coordination, selects a healthy uplink and enables procd.
Unchanged repeated apply does not arm rollback, reinstall files, or restart
services. Audit/healthcheck never install or stage files on the router.

Before mutation, require a clean network UCI transaction, inspect all routes
and rules and the active SSH path, reject router-output marking and conflicting
probe tables/priorities, and record preflight plus a verified external archive
in the tracking issue. Deployment saves an additional verified external archive
and arms the persistent two-stage openwrt_rollback guard. Its soft restore stops
the selector before restoring files; the hard stage reboots if not disarmed.
Backup failures stop the operation. A failed probe quorum leaves rollback armed.
Do not disable rollback merely because the deployment command failed.

Pilot only one router with independent recovery access. Explicitly verify the
backup path before activation; repeat apply and healthcheck. Schedule link-loss
and carrier-up blackhole tests separately with the operator, record return-path
symmetry, DNS, WG payload, XP2P SOCKS quorum and reverse SSH login in both
transition directions. Follow docs/openwrt-xp2p-workflows.md and the consuming
project's recovery and full-base XP2P artifact audit requirements.
