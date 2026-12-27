# Consumer Projects

The common collection is a reusable automation layer. Environment projects remain responsible for inventory, secrets, concrete topology files, and wrapper playbooks.

## Expected Split

Common collection:

- reusable roles;
- filter plugins;
- model contract documentation;
- validators and normalizers;
- reusable playbooks.

Environment project:

- inventory;
- host and group variables;
- vault files;
- real model files;
- wrapper playbooks that select scope and model files.

## Wrapper Playbook Pattern

Wrapper playbooks should pass model file paths and then import common playbooks.

```yaml
---
- import_playbook: ansible_common.core.validate_model
  vars:
    architecture_model_files:
      - "{{ inventory_env_dir }}/models/network/example.yml"

- import_playbook: ansible_common.core.normalize_model
  vars:
    architecture_model_files:
      - "{{ inventory_env_dir }}/models/network/example.yml"
```

The wrapper can then run environment-specific roles against the selected hosts. Common playbooks must not contain inventory paths, vault paths, or real environment identifiers.

## WireGuard OpenWrt Healthcheck Wrapper

Consumer projects select the model file, network id, and host scope, then import the reusable common playbook.

```yaml
---
- import_playbook: ansible_common.core.wireguard_openwrt_healthcheck
  vars:
    architecture_model_files:
      - "{{ inventory_env_dir }}/models/wireguard/main.yml"
    network_id: wg_main
    target_group: "{{ management_resolver_runtime_group }}_openwrt:&wireguard_wg_main"
```

The common playbook loads and normalizes the model, publishes `resolved_wireguard_network`, and runs the read-only OpenWrt checks. Inventory, vault files, real endpoints, and concrete group names remain in the consuming project.

For operator-facing playbooks, prefer model-level WireGuard dispatchers. The consumer project still selects the environment model and scope; common determines each member platform and calls the platform executor.

```yaml
---
- import_playbook: ansible_common.core.wireguard_healthcheck
  vars:
    architecture_model_files:
      - "{{ inventory_env_dir }}/models/wireguard/main.yml"
    network_id: wg_main
    target_group: wireguard_wg_main
```

The same wrapper shape applies to read-only discovery:

```yaml
---
- import_playbook: ansible_common.core.wireguard_openwrt_discovery
  vars:
    architecture_model_files:
      - "{{ inventory_env_dir }}/models/wireguard/main.yml"
    network_id: wg_main
    target_group: "{{ management_resolver_runtime_group }}_openwrt:&wireguard_wg_main"
```

## WireGuard OpenWrt Apply Wrapper

Apply wrappers should keep vault files, concrete model paths, scope selection, and confirmation flags in the consumer project.

```yaml
---
- import_playbook: ansible_common.core.wireguard_openwrt_apply
  vars:
    architecture_model_files:
      - "{{ inventory_env_dir }}/models/wireguard/main.yml"
    network_id: wg_main
    target_group: "{{ management_resolver_runtime_group }}_openwrt:&wireguard_wg_main"
    wireguard_openwrt_apply_confirm: true
```

The reusable apply role refuses to run unless `wireguard_openwrt_apply_confirm=true` is set.

## 3x-ui hub operations

`playbooks/three_x_ui_apply.yml` applies a hub model as independent
operations selected by `three_x_ui_apply_scope` (default: all modeled):
`inbound`, `clients`, `local_socks`, `reverse_routes` and `xray_state`
(outbounds, balancers, observatory and routing rules from the star model key
`xray_state`; owned hubs only). Example, clients only:

```sh
ansible-playbook ansible_common.core.three_x_ui_apply -e three_x_ui_star_id=HUB \
  -e three_x_ui_apply_enabled=true -e '{"three_x_ui_apply_scope": ["clients"]}'
```

`playbooks/three_x_ui_xray_state_apply.yml` runs only the `xray_state`
operation from a standalone model file through the panel API (check by
default, `-e three_x_ui_xray_state_operation=apply` to change).

## Windows Domain Controller Wrappers

The `ad_*`, `dns_*`, and `windows_interface_policies` playbooks take the
environment paths from the wrapper:

```yaml
---
- import_playbook: ansible_common.core.ad_audit
  vars:
    infrastructure_vault_file: "{{ lookup('ansible.builtin.config', 'CONFIG_FILE') | dirname }}/vault/prod.yml"
    infrastructure_default_inventory_env_dir: "{{ lookup('ansible.builtin.config', 'CONFIG_FILE') | dirname }}/inventory/prod"
```

- `infrastructure_default_inventory_env_dir` holds `models/ad` and `models/dns`;
  an `inventory_env_dir` from the inventory takes precedence.
- `ad_bootstrap` also needs `ad_bootstrap_default_target_group`, and
  `ad_rdp_access_gpo` needs `ad_rdp_access_gpo_default_target_group`.
