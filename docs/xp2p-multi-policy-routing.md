# XP2P multi-policy routing contract

Use the `ansible_common.core.xp2p_policy_plan` filter when one XP2P/Xray
client owns several independent application traffic classes. This differs
from a single preferred/fallback chain: changing the selected transport for
one policy must not rewrite another policy.

The operator-owned model supplies `traffic_policies`, a transport catalog,
underlay/local `direct_cidrs`, and an explicit `final_transport`. A routed
policy declares an ordered `candidates` list and must end with a modeled
`wan_direct` transport. A reject policy uses `action: reject` and produces a
managed Xray blackhole outbound.

The normalized plan contains:

- an Xray routing fragment with stable `secure-policy-<id>` rule tags;
- independent candidate probe rules with `secure-probe-<transport>` tags;
- an optional outbounds fragment for model-owned blackhole behavior;
- per-policy candidate tags and failure/recovery thresholds;
- all public endpoint addresses, forced through the direct underlay.

Probe hosts must be unique between simultaneously measured transports. Probe
rules precede application policies so an inactive fallback can be checked
without changing user traffic. Runtime failover implementations must update
only rules belonging to the selected policy ID and must preserve probe,
underlay, reject, final, and sibling-policy rules.

Concrete domains, CIDRs, endpoints, hub order, probes, and credentials belong
in the consuming environment repository. Common code owns validation,
rendering, scoped reconciliation, failover mechanics, and healthchecks.
