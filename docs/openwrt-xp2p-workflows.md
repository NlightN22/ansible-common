# OpenWrt, XP2P, and 3x-ui workflow ownership

All reusable roles, filters, scripts, and templates are collection source. A
consumer owns inventory, topology models, connection credentials, recovery
locations, schedules, and vault bindings. Never edit an installed collection.

## Consumer wrappers

The `openwrt_*`, `three_x_ui_*`, and `xp2p_topology_*` collection playbooks
preserve the established model workflows. Import them from small wrappers:

```yaml
- ansible.builtin.import_playbook: ansible_common.core.openwrt_reconcile
  vars:
    infrastructure_project_dir: "{{ lookup('ansible.builtin.config', 'CONFIG_FILE') | dirname }}"
    infrastructure_vault_file: "{{ infrastructure_project_dir }}/vault/prod.yml"
    openwrt_recovery_backup_root: /var/backups/openwrt-model-reconcile
```

Set `inventory_env_dir` in consumer inventory. Optional `infrastructure_vault_file`
is one controller-side vars file; no private vault variable names are embedded
in the collection. Management resolution uses `resolve_management_access.yml`
and the reusable `connectivity_resolver` role with an explicit operation scope.
Inspection workflows remain read-only on managed hosts. OpenWrt apply workflows
run serially. `infrastructure_project_dir` points to consumer caches and logs.
The collection includes native routing templates; models select template names,
not paths into a consumer checkout.

The remaining `openwrt_*` legacy roles preserve existing variable interfaces.
`three_x_ui_hub` contains bootstrap, panel REST apply/healthcheck, and xp2pdiag
update entry points. Its generic web base path is `/`; consumers must declare
an existing private panel path explicitly. `scripts/three-x-ui` and its Python
package are the shared manual API tool. Protocol-aware deletion is preserved.

## Independent policy failover

`openwrt_policy.yml` resolves an explicit `target_group` and invokes
`xp2p_openwrt_policy` with `audit` as the default operation. Select
`xp2p_openwrt_policy_operation: apply` explicitly for guarded installation.
The role accepts a router model containing `policy` and
`dataplane.xp2p`. Optional `dataplane.intercept.enabled: true` enables its
model-scoped procd controller. Each route policy has its own candidate order,
failure count, and recovery count. A switch changes only that policy's exact
`secure-policy-*` rule tags, including its multiple match rules. Reject rules,
unowned rules, and other policies are retained.

Each proxy transport requires three unique SOCKS HTTP probes and a declared
`probe_policy.required_successes`. Probe hosts must be distinct between
simultaneously measured transports so generated probe rules select the intended
outbound. Transport probes use the declared local SOCKS listener; heartbeat or
an open port is not proof of egress. Runtime state is outside XP2P watched trees.

The platform `scripts/openwrt/intercept-control` owns UCI-visible interception.
It disables capture after consecutive TUN/egress failures and restores it after
the configured consecutive successes. It restores the policy default route if
the client recreates its TUN device. Adoption requires a verified external
recovery archive, a successful preflight, and persistent two-stage rollback.
An active legacy single-chain controller must be explicitly disabled first.

The existing single-chain `openwrt_transport_failover` also delegates route
recovery to `openwrt_route_control`: `restore-intercept-routes` reconstructs only
the UCI-owned table default and missing enabled rule. It never enables a
UCI-disabled interception rule, changes a system table, or reloads networking.
A missing TUN leaves the emergency direct-WAN state in place.

## Native DNS forwarding

Declare forwards on an XP2P client member as `dns_forwards`, or on a policy
router under `dataplane.xp2p.dns_forwards`:

```yaml
dns_forwards:
  - domain: internal.example.test
    target: 192.0.2.53:53
    intercept: false
  - domain: retired.example.test
    state: absent
```

`xp2p_client_apply/tasks/dns_forward.yml` uses `xp2p client dns-forward add` and
`remove`; `dns_forward_operation` is exposed as
`xp2p_client_dns_forward_operation: apply|healthcheck` and defaults to inspection.
Only explicitly declared domains are removed. DNS interception is global in
XP2P, so deleting a domain never disables interception belonging to other
entries. `intercept: false` does not disable an already active global intercept.

The planner compares native JSON listing, the read-only native state file, and
actual dnsmasq server entries. The state file supplies the upstream target,
which the current CLI listing omits. No XP2P state file is edited directly.
Unchanged desired state does not call mutation commands. Keep external recovery
coverage for `/etc/config/dhcp`, `/etc/config/firewall`, XP2P client configuration,
and `/etc/xp2p/dns-forward-state.json` before applying DNS changes. Policy
interception applies DNS within its persistent rollback window.

## Controller commands and schedules

Standalone tools live under `scripts/`. Environment launchers may set
`INFRA_PROJECT_DIR` and environment-specific scope/defaults, then exec the
installed shared command. Shared diagnostic tools accept explicit SSH keys,
model roots, host patterns, and inventory paths. They contain no private host
catalog. Controller maintenance units are rendered by
`openwrt_common/tasks/controller_schedule.yml` from `openwrt_controller_schedules`.
Installing a schedule is explicit; importing other workflows never installs it.
