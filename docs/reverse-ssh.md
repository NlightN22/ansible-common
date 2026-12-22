# Model-driven reverse SSH recovery

OpenWrt routers behind NAT keep a persistent reverse SSH tunnel to a Linux
hub. One environment model describes the hub and all clients; common code
configures both sides. Consumer projects keep only the model and a thin
wrapper playbook.

## Model

One file, one root object:

```yaml
reverse_ssh_recovery:
  id: management
  # Controller key installed into the router's dropbear authorized_keys.
  controller_public_key: ssh-ed25519 AAAA... controller
  hub:
    host: hub.example.test        # inventory host managed by Ansible
    address: 192.0.2.10           # address routers dial (default: host)
    ssh_port: 22
    user: root
    host_key: ssh-ed25519 AAAA... # hub sshd host key pinned on routers
  clients:
    - host: branch-router         # inventory host of the router
      active: true
      remote_port: 22023          # unique hub loopback listener
      public_key: ssh-ed25519 AAAA...  # printed by bootstrap; empty until then
      # optional: identity_file, remote_bind_address (127.0.0.1|::1),
      #           target_host (127.0.0.1), target_port (22)
```

Validation (`playbooks/tasks/reverse_ssh/load_model.yml`): unique client
hosts and ports, loopback listeners on ports 1024-65535, single-line OpenSSH
public keys. The router inventory entry uses the listener, for example
`ansible_host: 127.0.0.1`, `ansible_port: 22023` with a dedicated
`UserKnownHostsFile`.

## What each side gets

Hub (`reverse_ssh_hub_lease`):

- one `authorized_keys` line per active client with a public key:
  `restrict,port-forwarding,permitlisten="127.0.0.1:PORT",permitopen=...,command=...`;
  the key can only hold its own listener and run the release command;
- `/usr/local/sbin/reverse-ssh-lease`: frees an allowlisted listener only when
  it is owned by sshd;
- sshd `ClientAliveInterval 15` / `ClientAliveCountMax 4`, so dead sessions
  are dropped within about a minute.

Router (`openwrt_reverse_ssh`):

- UCI `autossh.secure_reverse_ssh` (other sections on the same listener are
  removed), `ExitOnForwardFailure=yes`, keepalive 30 x 3;
- `/usr/libexec/reverse-ssh-connect` as the autossh `path`: before each
  connection it asks the hub to release this router's listener, so a reboot
  or WAN change does not wait for the old session to time out;
- autossh restarts run detached through `start-stop-daemon` and
  `/usr/libexec/reverse-ssh-restart`, then a raw reachability probe waits,
  because Ansible usually reaches the router through this tunnel.

## Workflow

1. Add the client to the model with `remote_port` and an empty `public_key`,
   and add the router to inventory with that listener.
2. Print the one-time bootstrap command and run it as root on the router
   (console, LAN or temporary WAN access):

   ```sh
   ansible-playbook ansible_common.core.reverse_ssh_bootstrap_command \
     -e reverse_ssh_model_file=MODEL -e reverse_ssh_client_host=branch-router
   ```

   The router pins the hub host key, trusts the controller key, installs
   autossh and prints `ROUTER_PUBLIC_KEY=...`.
3. Put that key into the model and converge hub and router:

   ```sh
   ansible-playbook ansible_common.core.reverse_ssh_apply \
     -e reverse_ssh_model_file=MODEL -e target_group=branch-router
   ```

   The hub play authorizes the key first; the router play waits until the
   tunnel is up and then converges it. Use `-e reverse_ssh_scope=hub` to
   update only the hub (for example after removing a client).

Repeat runs are idempotent: unchanged models do not restart autossh or sshd.
