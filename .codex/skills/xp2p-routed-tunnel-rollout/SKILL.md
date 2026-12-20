---
name: xp2p-routed-tunnel-rollout
description: Model, apply, or diagnose native IP-routed XP2P TUN connectivity, including split/full routing, role addresses, reverse routes, and coexistence with other TUN or policy-routing owners.
---

# XP2P Routed Tunnel Rollout

Use this skill when the required outcome is ordinary IP connectivity through
XP2P rather than application-specific SOCKS access.

## Model contract

Treat proxy/SOCKS mode as a transport-validation stage, not as completion of a
routed tunnel request. Require the selected XP2P topology to declare:

- `tunnel.mode`: `tun` or `proxy`;
- `tunnel.routing_mode`: `split` or `full` for TUN mode;
- client and server TUN interface names and CIDR addresses;
- one management CIDR for every routed member;
- explicit split CIDRs, or an explicit full-tunnel outbound selection.

Default management deployments to TUN split mode. Full mode is valid only when
the operator explicitly wants a default route through XP2P. Never route the
public XP2P endpoint through its own tunnel.

Keep concrete hosts and addresses in the environment model. Validation,
normalization, apply, healthcheck, and rollback behavior belongs in the common
collection.

## Preflight and recovery

Before enabling TUN or changing routes, record the active control path and
inspect every route owner: main and non-main tables, `ip rule`, UCI network and
firewall state, nftables, proxy endpoints, sing-box, Xray, WireGuard, PBR, and
failover services. Check the public endpoint route separately from inner
management routes.

For OpenWrt, create and verify a fresh external recovery backup and retain an
independent control channel. Apply one router at a time. Do not globally reload
networking or firewall to activate an XP2P route.

## Staged rollout

1. Validate the existing proxy transport and native XP2P heartbeat.
2. Reconcile Desired TUN names, addresses, mode, and split/full policy.
3. Enable the hub TUN and its narrow reverse routes first.
4. Verify hub-to-client IP traffic while the recovery channel remains active.
5. Enable each client TUN serially, with narrow split routes before any wider
   policy.
6. Prove that the public endpoint still uses its underlay and that unrelated
   TUN/policy owners retain their routes and rules.
7. Verify direct application traffic by IP in both directions, including TCP
   and UDP, then repeat the unchanged apply and require zero changes.

Use XP2P's current `commands_map` as the CLI source of truth. If native XP2P
mode, route, or runtime behavior fails after the declared configuration is
verified, stop and collect client/server debug bundles; do not hide the failure
with ad-hoc routes, nftables rules, or persistent `/tmp` state.
