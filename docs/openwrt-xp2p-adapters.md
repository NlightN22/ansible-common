# Reusing OpenWrt XP2P adapters

Keep inventory, model selection, panel URLs, and Vault bindings in the consuming
project. The following focused task entry points compose the existing common
capabilities without opting into the native routed-TUN workflow.

## Packages, service baseline, and redirects

`xp2p_package_install` defaults to its existing model-pinned package workflow.
The explicit `xp2p_package_install_method=bootstrap` compatibility backend is
OpenWrt-only. It uses `xp2p_package_bootstrap_url`, skips an installed package
unless `xp2p_package_force_install=true`, downloads the installer completely,
checks its shell syntax, then executes it. A failed download is never piped into
a shell. This compatibility backend does not replace the model-pinned workflow.

`xp2p_client_apply`, `tasks_from: service`, accepts:

- `xp2p_member_platform`;
- `xp2p_client_nofile_limit` (zero leaves the limit unchanged);
- `xp2p_client_procd_service_path` (the XP2P procd definition).

On OpenWrt it delegates to `openwrt_common`, `tasks_from: service`. That generic
entry point accepts `openwrt_service_name`, `openwrt_service_definition_path`,
and `openwrt_service_nofile_limit`. It enables the service and restarts it only
when its descriptor limit changes. Stable runs do not rewrite the definition
or restart the service. Existing standalone nofile lines are replaced rather
than duplicated; ambiguous combined limit declarations fail without writing.

`xp2p_client_apply`, `tasks_from: redirects`, accepts the existing
`xp2p_managed_redirects_enabled`, `xp2p_client_config_path`,
`xp2p_client_redirects`, `xp2p_redirect_outbound_tag`, and
`xp2p_redirect_settle_seconds` variables. This is the same implementation used
by the full client apply, not a separate redirect renderer.

These partial entry points do not validate or enable a native tunnel contract,
install failover, or run an unrelated client-wide apply. Redirects retain their
existing route semantics.

## Panel credential adapter

`three_x_ui_hub`, `tasks_from: client_endpoint`, takes:

- `three_x_ui_client_endpoint_star`: selected 3x-ui model;
- `three_x_ui_client_endpoint_intent`: one already normalized XP2P intent;
- `three_x_ui_client_endpoint_node_id`: the consuming client host id;
- `three_x_ui_client_endpoint_panel_url`: explicit panel base URL;
- `three_x_ui_client_endpoint_username` and `_password`: panel credentials;
- optional `_validate_certs` (default true), `_timeout` (10), and `_replace` (false).

It logs in and reads `/panel/api/inbounds/list` on the controller, then publishes
`three_x_ui_resolved_client_endpoint`. It neither creates panel clients nor
changes panel configuration or router state. Credential-bearing tasks are
`no_log`; controller requests bypass environment HTTP proxies.

The adapter currently supports Trojan panel clients. It rejects protocol
mismatches, ambiguous selections, and disabled clients. Link credentials and
query fields are percent-encoded. The resulting intent keeps its source, tag,
state, and existing safety settings and can be passed directly to
`xp2p_client_endpoints` for its existing scoped apply and healthcheck operations.

Use `xp2p_client_endpoint_intents` to aggregate declared models, validate sibling
endpoints, resolve this one panel credential, then call `xp2p_client_endpoints`.
The endpoint role remains the owner of endpoint installation, replacement
gates, settle waits, service start/restart, and post-apply endpoint verification.
Do not add a second unconditional service start in the consuming wrapper.
