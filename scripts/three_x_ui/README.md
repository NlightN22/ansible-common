# 3x-ui REST API tools

These scripts provide a small operator-facing wrapper around the 3x-ui panel REST API.

Set connection variables:

```bash
export THREE_X_UI_PANEL_URL="https://panel.example.test:36588/panel"
export THREE_X_UI_USERNAME="..."
export THREE_X_UI_PASSWORD="..."
```

Common commands:

```bash
scripts/three-x-ui login-check
scripts/three-x-ui inbounds
scripts/three-x-ui clients --inbound-id 1
scripts/three-x-ui stats --inbound-id 1
scripts/three-x-ui fallback list --inbound-id 1
scripts/three-x-ui fallback set-dest --inbound-id 1 --old-dest mirotalksfu:3010 --new-dest 127.0.0.1:3010 --check
scripts/three-x-ui fallback set-dest --inbound-id 1 --old-dest mirotalksfu:3010 --new-dest 127.0.0.1:3010
scripts/three-x-ui xray-config
scripts/three-x-ui reverse list
scripts/three-x-ui reverse add --tag branch-hub-example-test.rev --domain branch-hub-example-test.rev
scripts/three-x-ui route list --outbound-tag branch-hub-example-test.rev
scripts/three-x-ui route add --outbound-tag branch-hub-example-test.rev --ip 192.0.2.0/24
scripts/three-x-ui xray-apply --spec /path/to/xray-state.json
scripts/three-x-ui add-trojan --inbound-id 1 --email branch-router
scripts/three-x-ui update-comment --inbound-id 1 --email branch-router
scripts/three-x-ui delete --inbound-id 1 --email branch-router
scripts/three-x-ui model-summary --model inventory/prod/models/three_x_ui/example.yml
```

Deletion is protocol-aware:

- Trojan clients are deleted by `password`.
- VLESS and VMess clients are deleted by `id`.
- Shadowsocks clients are deleted by `email`.

The tool ignores environment proxy variables by default. Pass `--use-env-proxy` when the request must use proxy settings from the shell environment.

Use the panel REST API as the default mutation path for 3x-ui. Newer panel versions expose an OpenAPI document at `<panel-url>/panel/api/openapi.json`, and the panel UI may link to Swagger API docs. Older deployments may not expose that endpoint; use the checked project notes under `docs/tasks/completed/*3x-ui*` and validate with read-only or dry-run calls before mutation. Direct SQLite changes are a last resort only when the API does not expose the operation or the API is unavailable; create a database backup and record why the API was not used.

`xray-apply` accepts a JSON spec with `reverse_portals`, `routes`, `outbounds`,
`dns`, and `inbounds` sections. It reads the full Xray config through the panel
HTTP API, updates the requested sections, saves the full config back through
`/panel/xray/update`, and restarts Xray only when something changed. Inbound
entries are matched by their `tag`; existing entries with other tags are kept.

`fallback set-dest` updates `settings.fallbacks[].dest` for an inbound through `/panel/api/inbounds/update/{id}`. Use `--check` first to verify how many fallback entries match before applying the change.
