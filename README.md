# Ansible Common

Reusable, environment-neutral Ansible collection for shared infrastructure automation.

This collection is intended to hold logic that can be reused by multiple Ansible projects without carrying inventory, secrets, vault files, host-specific variables, or environment-specific topology data.

## Contents

- `roles/common`: baseline Linux package and timezone tasks.
- `roles/openwrt_common`: baseline OpenWrt hostname, timezone, package, shell, script directory, and healthcheck tasks.
- `roles/model_load`: load one or more environment model fragments into `architecture_model`.
- `roles/model_validate`: validation for the versioned architecture model contract.
- `roles/model_normalize`: normalization entry point that publishes `resolved_architecture`.
- `roles/openwrt_rollback`: reusable OpenWrt rollback guard for risky network changes.
- `roles/wireguard_apply`: model-level WireGuard apply dispatcher.
- `roles/wireguard_discovery`: model-level WireGuard discovery dispatcher.
- `roles/wireguard_healthcheck`: model-level WireGuard healthcheck dispatcher.
- `roles/wireguard_member_context`: normalized member platform and context selection.
- `roles/wireguard_openwrt_apply`: WireGuard OpenWrt package install, UCI apply, restart, and verification.
- `roles/wireguard_openwrt_discovery`: read-only WireGuard OpenWrt runtime and routing discovery.
- `roles/wireguard_openwrt_healthcheck`: read-only WireGuard OpenWrt runtime, route, UCI, and firewall checks.
- `roles/rdp_gateway_integration_test`: reusable FreeRDP authentication tests through an RD Gateway.
- `plugins/filter/model.py`: filters for model loading, validation, normalization, and access helpers.
- `docs/model_contract.md`: version 1 architecture model contract.
- `docs/consumer_projects.md`: wrapper playbook and project boundary guidance.
- `scripts/install-ssh-authorized-key.sh`: inventory SSH key installation and standalone Linux/OpenWrt bootstrap; see [usage](docs/ssh-authorized-key.md).
- `playbooks/load_model.yml`: reusable model loading playbook.
- `playbooks/validate_model.yml`: reusable model validation playbook.
- `playbooks/normalize_model.yml`: reusable model normalization playbook.
- `playbooks/diagnostics.yml`: reusable model diagnostics playbook.
- `playbooks/render_network_configs.yml`: reusable normalized network rendering playbook.
- `playbooks/wireguard_apply.yml`: model-level WireGuard apply playbook.
- `playbooks/wireguard_discovery.yml`: model-level WireGuard discovery playbook.
- `playbooks/wireguard_healthcheck.yml`: model-level WireGuard healthcheck playbook.
- `playbooks/wireguard_openwrt_apply.yml`: reusable WireGuard OpenWrt apply playbook.
- `playbooks/wireguard_openwrt_discovery.yml`: reusable WireGuard OpenWrt discovery playbook.
- `playbooks/wireguard_openwrt_healthcheck.yml`: reusable WireGuard OpenWrt healthcheck playbook.
- `playbooks/rdp_gateway_access_healthcheck.yml`: reusable RD Gateway access healthcheck playbook.
- `playbooks/reverse_ssh_apply.yml`, `playbooks/reverse_ssh_bootstrap_command.yml`, `roles/reverse_ssh_hub_lease`, `roles/openwrt_reverse_ssh`, `scripts/openwrt/bootstrap-reverse-ssh`: model-driven OpenWrt reverse SSH recovery for hub and routers; see [usage](docs/reverse-ssh.md).
- `playbooks/ad_*.yml`, `playbooks/dns_*.yml`, `playbooks/windows_interface_policies.yml`, `roles/windows_ad_*`: Windows domain controller AD, DNS, GPO, and network identity workflows; see [consumer wrappers](docs/consumer_projects.md#windows-domain-controller-wrappers).

## Consumer Project Usage

Install this collection from a pinned release in production projects:

```yaml
---
collections:
  - name: git+ssh://git@example.invalid/ansible-common.git
    type: git
    version: v0.1.0
```

For local development, a consumer project may reference a sibling checkout:

```yaml
---
collections:
  - name: ../ansible-common
    type: dir
```

Use roles through fully qualified collection names:

```yaml
roles:
  - role: ansible_common.core.common
```

Use reusable playbooks from wrapper playbooks in the consuming project:

```yaml
---
- import_playbook: ansible_common.core.validate_model
  vars:
    architecture_model_files:
      - "{{ inventory_env_dir }}/models/network/example.yml"
```

## Data Boundary

Do not add inventories, vault files, SSH keys, real hostnames, real IP addresses, internal domains, customer names, or environment-specific topology files to this collection. Those belong in the consuming Ansible projects.

OpenWrt LAN interception, independent XP2P policy failover, native DNS forwards,
TUN route recovery, panel bootstrap/API tooling, and consumer wrapper contracts
are documented in [OpenWrt/XP2P workflow ownership](docs/openwrt-xp2p-workflows.md).

Model-driven underlay failover, isolated probes and guarded bootstrap/apply are
documented in [OpenWrt multi-WAN](docs/openwrt-multiwan.md).
