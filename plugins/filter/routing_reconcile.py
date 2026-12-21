"""Compare owned Xray fragments without mistaking legitimate failover for drift."""

from copy import deepcopy
from ansible.errors import AnsibleFilterError


def _canonical(value):
    if isinstance(value, dict):
        return {key: _canonical(item) for key, item in value.items()}
    if isinstance(value, list):
        # Destination and tag lists are sets; rule order remains significant.
        items = [_canonical(item) for item in value]
        return sorted(items) if all(isinstance(item, str) for item in items) else items
    return value


def xray_fragment_plan(expected, observed, candidate_tags=None):
    if not isinstance(expected, dict) or not isinstance(expected.get("rules"), list):
        raise AnsibleFilterError("Expected Xray fragment must contain a rules list")
    observed = observed if isinstance(observed, dict) else {}
    managed = observed.get("managed", {})
    managed = managed if isinstance(managed, dict) else {}
    runtime = observed.get("runtime", {})
    runtime = runtime if isinstance(runtime, dict) else {}
    candidates = set(candidate_tags or [])
    actual_tags = {
        rule.get("outboundTag") for rule in managed.get("rules", [])
        if isinstance(rule, dict) and rule.get("outboundTag") in candidates
    }
    desired = deepcopy(expected)
    # A healthy, selected fallback may replace all modeled proxy actions.
    if len(actual_tags) == 1:
        selected = next(iter(actual_tags))
        for rule in desired["rules"]:
            if rule.get("outboundTag") in candidates:
                rule["outboundTag"] = selected
    rules = desired["rules"]
    runtime_rules = runtime.get("rules", [])
    prelude = runtime_rules[:-len(rules)] if isinstance(runtime_rules, list) else []
    unexpected_prelude = any(
        not isinstance(rule, dict)
        or not str(rule.get("ruleTag", "")).startswith("xp2p-")
        for rule in prelude
    )
    return {
        "desired": desired,
        "file_changed": _canonical(managed) != _canonical(desired),
        "runtime_changed": (
            not isinstance(runtime_rules, list)
            or unexpected_prelude
            or len(runtime_rules) < len(rules)
            or _canonical(runtime_rules[-len(rules):]) != _canonical(rules)
        ),
    }


def xray_multi_policy_fragment_plan(expected, observed, policy_candidates=None):
    """Preserve one legitimate runtime selection for every tagged policy."""
    if not isinstance(expected, dict) or not isinstance(expected.get("rules"), list):
        raise AnsibleFilterError("Expected Xray fragment must contain a rules list")
    if not isinstance(policy_candidates, dict):
        raise AnsibleFilterError("policy_candidates must be a mapping")
    observed = observed if isinstance(observed, dict) else {}
    managed = observed.get("managed", {})
    managed = managed if isinstance(managed, dict) else {}
    runtime = observed.get("runtime", {})
    runtime = runtime if isinstance(runtime, dict) else {}

    desired = deepcopy(expected)
    managed_rules = managed.get("rules", [])
    for policy_id, raw_candidates in policy_candidates.items():
        candidates = set(raw_candidates if isinstance(raw_candidates, list) else [])
        if not candidates:
            raise AnsibleFilterError(f"policy {policy_id!r} has no candidate tags")
        rule_tag = f"secure-policy-{policy_id}"
        def belongs_to_policy(rule) -> bool:
            tag = str(rule.get("ruleTag", ""))
            return tag == rule_tag or tag.startswith(f"{rule_tag}-match-")
        actual = {
            rule.get("outboundTag")
            for rule in managed_rules
            if isinstance(rule, dict)
            and belongs_to_policy(rule)
            and rule.get("outboundTag") in candidates
        }
        if len(actual) > 1:
            raise AnsibleFilterError(f"policy {policy_id!r} has ambiguous active outbounds")
        if len(actual) == 1:
            selected = next(iter(actual))
            for rule in desired["rules"]:
                if belongs_to_policy(rule):
                    rule["outboundTag"] = selected

    rules = desired["rules"]
    runtime_rules = runtime.get("rules", [])
    prelude = runtime_rules[:-len(rules)] if isinstance(runtime_rules, list) and rules else runtime_rules
    unexpected_prelude = any(
        not isinstance(rule, dict)
        or not str(rule.get("ruleTag", "")).startswith("xp2p-")
        for rule in prelude
    )
    return {
        "desired": desired,
        "file_changed": _canonical(managed) != _canonical(desired),
        "runtime_changed": (
            not isinstance(runtime_rules, list)
            or unexpected_prelude
            or len(runtime_rules) < len(rules)
            or _canonical(runtime_rules[-len(rules):]) != _canonical(rules)
        ),
    }


class FilterModule:
    def filters(self):
        return {
            "xray_fragment_plan": xray_fragment_plan,
            "xray_multi_policy_fragment_plan": xray_multi_policy_fragment_plan,
        }
