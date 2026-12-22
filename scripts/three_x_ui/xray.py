from __future__ import annotations

from copy import deepcopy
from typing import Any


API_ROUTE = {"type": "field", "inboundTag": ["api"], "outboundTag": "api"}


def ensure_routing_rules(config: dict[str, Any]) -> list[dict[str, Any]]:
    routing = config.setdefault("routing", {})
    rules = routing.setdefault("rules", [])
    if not isinstance(rules, list):
        raise ValueError("xray config .routing.rules must be a list")
    return rules


def ensure_reverse_portals(config: dict[str, Any]) -> list[dict[str, Any]]:
    reverse = config.setdefault("reverse", {})
    portals = reverse.setdefault("portals", [])
    if not isinstance(portals, list):
        raise ValueError("xray config .reverse.portals must be a list")
    return portals


def ensure_outbounds(config: dict[str, Any]) -> list[dict[str, Any]]:
    outbounds = config.setdefault("outbounds", [])
    if not isinstance(outbounds, list):
        raise ValueError("xray config .outbounds must be a list")
    return outbounds


def ensure_inbounds(config: dict[str, Any]) -> list[dict[str, Any]]:
    inbounds = config.setdefault("inbounds", [])
    if not isinstance(inbounds, list):
        raise ValueError("xray config .inbounds must be a list")
    return inbounds


def validate_api_route(config: dict[str, Any]) -> None:
    rules = ensure_routing_rules(config)
    if rules and rules[0] == API_ROUTE:
        return
    if any(rule == API_ROUTE for rule in rules):
        return
    raise ValueError("xray config is missing the 3x-ui API routing rule")


def find_route(config: dict[str, Any], match: dict[str, Any]) -> list[dict[str, Any]]:
    return [rule for rule in ensure_routing_rules(config) if dict_matches(rule, match)]


def add_route(config: dict[str, Any], route: dict[str, Any], position: str | int | None = None) -> bool:
    rules = ensure_routing_rules(config)
    normalized = normalize_route(route)
    equivalent_indexes = [
        index for index, rule in enumerate(rules) if route_identity(rule) == route_identity(normalized)
    ]
    if equivalent_indexes:
        exact_index = next((index for index in equivalent_indexes if routes_equal(rules[index], normalized)), None)
        keep_index = exact_index if exact_index is not None else equivalent_indexes[0]
        changed = not routes_equal(rules[keep_index], normalized) or len(equivalent_indexes) > 1
        rules[keep_index] = normalized
        config["routing"]["rules"] = [
            rule for index, rule in enumerate(rules) if index == keep_index or index not in equivalent_indexes
        ]
        moved = sort_related_route_group(config, normalized.get("outboundTag"))
        return changed or moved
    if any(routes_equal(rule, normalized) for rule in rules):
        return False
    index = route_insert_index(rules, normalized, position)
    rules.insert(index, normalized)
    return True


def update_route(config: dict[str, Any], match: dict[str, Any], new_route: dict[str, Any]) -> int:
    rules = ensure_routing_rules(config)
    normalized = normalize_route(new_route)
    updated = 0
    for index, rule in enumerate(list(rules)):
        if dict_matches(rule, match):
            if rule != normalized:
                rules[index] = deepcopy(normalized)
                updated += 1
    deduplicate_routes(config)
    return updated


def delete_route(config: dict[str, Any], match: dict[str, Any]) -> int:
    rules = ensure_routing_rules(config)
    kept = []
    deleted = 0
    for rule in rules:
        if rule == API_ROUTE or not dict_matches(rule, match):
            kept.append(rule)
        else:
            deleted += 1
    if deleted:
        config["routing"]["rules"] = kept
    return deleted


def find_reverse_portal(
    config: dict[str, Any],
    tag: str | None = None,
    domain: str | None = None,
) -> list[dict[str, Any]]:
    match = {key: value for key, value in {"tag": tag, "domain": domain}.items() if value is not None}
    return [portal for portal in ensure_reverse_portals(config) if dict_matches(portal, match)]


def add_reverse_portal(config: dict[str, Any], tag: str, domain: str) -> bool:
    portals = ensure_reverse_portals(config)
    if any(portal.get("tag") == tag for portal in portals):
        return False
    portal = {"tag": tag, "domain": domain}
    if portal in portals:
        return False
    portals.append(portal)
    return True


def update_reverse_portal(
    config: dict[str, Any],
    match: dict[str, Any],
    new_portal: dict[str, Any],
) -> int:
    portals = ensure_reverse_portals(config)
    updated = 0
    normalized = {"tag": new_portal["tag"], "domain": new_portal["domain"]}
    for index, portal in enumerate(list(portals)):
        if dict_matches(portal, match):
            if portal != normalized:
                portals[index] = deepcopy(normalized)
                updated += 1
    deduplicate_reverse_portals(config)
    return updated


def delete_reverse_portal(config: dict[str, Any], match: dict[str, Any], cascade: bool = False) -> int:
    portals = ensure_reverse_portals(config)
    deleted_tags = [portal.get("tag") for portal in portals if dict_matches(portal, match)]
    kept = [portal for portal in portals if not dict_matches(portal, match)]
    deleted = len(portals) - len(kept)
    if deleted:
        config["reverse"]["portals"] = kept
    if cascade:
        for tag in deleted_tags:
            if tag:
                delete_route(config, {"outboundTag": tag})
    return deleted


def apply_xray_state(
    config: dict[str, Any],
    routes: list[dict[str, Any]] | None = None,
    reverse_portals: list[dict[str, Any]] | None = None,
    outbounds: list[dict[str, Any]] | None = None,
    dns: dict[str, Any] | None = None,
    inbounds: list[dict[str, Any]] | None = None,
    balancers: list[dict[str, Any]] | None = None,
    observatory: dict[str, Any] | None = None,
) -> dict[str, int]:
    changed = {
        "routes_added": 0,
        "routes_deleted": 0,
        "portals_added": 0,
        "portals_deleted": 0,
        "outbounds_added": 0,
        "outbounds_deleted": 0,
        "outbounds_updated": 0,
        "dns_updated": 0,
        "inbounds_added": 0,
        "inbounds_updated": 0,
        "balancers_updated": 0,
        "balancers_deleted": 0,
        "observatory_updated": 0,
    }
    ensure_routing_rules(config)
    ensure_reverse_portals(config)
    ensure_outbounds(config)
    ensure_inbounds(config)

    if dns is not None and config.get("dns") != dns:
        config["dns"] = deepcopy(dns)
        changed["dns_updated"] = 1

    for inbound in inbounds or []:
        tag = inbound.get("tag", "")
        if not tag:
            raise ValueError("xray inbound requires a tag")
        normalized = deepcopy({key: value for key, value in inbound.items() if key not in {"state", "match"}})
        current_index = next(
            (index for index, current in enumerate(ensure_inbounds(config)) if current.get("tag") == tag),
            None,
        )
        if current_index is None:
            ensure_inbounds(config).append(normalized)
            changed["inbounds_added"] += 1
        elif ensure_inbounds(config)[current_index] != normalized:
            ensure_inbounds(config)[current_index] = normalized
            changed["inbounds_updated"] += 1

    for outbound in outbounds or []:
        state = outbound.get("state", "present")
        if state == "present":
            changed["outbounds_added"] += int(ensure_outbound(config, outbound))
        elif state == "absent":
            changed["outbounds_deleted"] += delete_outbound(config, outbound.get("tag", ""))
        elif state == "update":
            changed["outbounds_updated"] += update_outbound(config, outbound)
        elif state == "check":
            continue
        else:
            raise ValueError(f"unsupported outbound state: {state}")

    for balancer in balancers or []:
        updated, deleted = apply_balancer(config, balancer)
        changed["balancers_updated"] += updated
        changed["balancers_deleted"] += deleted

    if observatory is not None:
        if observatory == {} and "observatory" in config:
            del config["observatory"]
            changed["observatory_updated"] = 1
        elif observatory and config.get("observatory") != observatory:
            config["observatory"] = deepcopy(observatory)
            changed["observatory_updated"] = 1

    for portal in reverse_portals or []:
        state = portal.get("state", "present")
        if state == "present":
            changed["portals_added"] += int(add_reverse_portal(config, portal["tag"], portal["domain"]))
        elif state == "absent":
            changed["portals_deleted"] += delete_reverse_portal(
                config,
                portal_match(portal),
                cascade=bool(portal.get("cascade", False)),
            )
        elif state == "update":
            changed["portals_added"] += update_reverse_portal(config, portal["match"], portal)
        elif state == "check":
            continue
        else:
            raise ValueError(f"unsupported reverse portal state: {state}")

    for route in routes or []:
        state = route.get("state", "present")
        route_body = {key: value for key, value in route.items() if key not in {"state", "match"}}
        if state == "present":
            changed["routes_added"] += int(add_route(config, route_body))
        elif state == "absent":
            changed["routes_deleted"] += delete_route(config, route.get("match") or route_body)
        elif state == "update":
            changed["routes_added"] += update_route(config, route["match"], route_body)
        elif state == "check":
            continue
        else:
            raise ValueError(f"unsupported route state: {state}")

    validate_api_route(config)
    validate_balancer_references(config)
    return changed


def ensure_outbound(config: dict[str, Any], outbound: dict[str, Any]) -> bool:
    tag = outbound.get("tag", "")
    if not tag:
        raise ValueError("xray outbound requires a tag")
    outbounds = ensure_outbounds(config)
    normalized = {key: deepcopy(value) for key, value in outbound.items() if key not in {"state", "match"}}
    for index, current in enumerate(outbounds):
        if current.get("tag") == tag:
            changed = current != normalized
            outbounds[index] = normalized
            return changed
    outbounds.append(normalized)
    return True


def update_outbound(config: dict[str, Any], outbound: dict[str, Any]) -> int:
    match = outbound.get("match") or {"tag": outbound.get("tag", "")}
    normalized = {key: deepcopy(value) for key, value in outbound.items() if key not in {"state", "match"}}
    updated = 0
    for index, current in enumerate(ensure_outbounds(config)):
        if dict_matches(current, match) and current != normalized:
            ensure_outbounds(config)[index] = normalized
            updated += 1
    return updated


def delete_outbound(config: dict[str, Any], tag: str) -> int:
    if not tag:
        return 0
    outbounds = ensure_outbounds(config)
    kept = [outbound for outbound in outbounds if outbound.get("tag") != tag]
    deleted = len(outbounds) - len(kept)
    if deleted:
        config["outbounds"] = kept
    return deleted


def normalize_route(route: dict[str, Any]) -> dict[str, Any]:
    normalized = deepcopy(route)
    normalized.setdefault("type", "field")
    for key in ("domain", "ip", "inboundTag"):
        if key in normalized and isinstance(normalized[key], str):
            normalized[key] = [normalized[key]]
    return normalized


def route_insert_index(
    rules: list[dict[str, Any]],
    route: dict[str, Any],
    position: str | int | None,
) -> int:
    if isinstance(position, int):
        return max(0, min(position, len(rules)))
    if position == "end":
        return len(rules)

    outbound_tag = route.get("outboundTag")
    if outbound_tag:
        matching_indexes = [index for index, rule in enumerate(rules) if rule.get("outboundTag") == outbound_tag]
        if matching_indexes:
            if "ip" in route:
                domain_indexes = [index for index in matching_indexes if "domain" in rules[index]]
                if domain_indexes:
                    return domain_indexes[-1] + 1
            return matching_indexes[-1] + 1

    return first_non_service_index(rules)


def first_non_service_index(rules: list[dict[str, Any]]) -> int:
    service_indexes = [index for index, rule in enumerate(rules) if is_service_route(rule)]
    if service_indexes:
        return service_indexes[-1] + 1
    return 0


def deduplicate_routes(config: dict[str, Any]) -> None:
    rules = ensure_routing_rules(config)
    unique = []
    seen_identities = set()
    for rule in rules:
        identity = route_identity(rule)
        if identity in seen_identities:
            continue
        seen_identities.add(identity)
        unique.append(rule)
    config["routing"]["rules"] = unique


def deduplicate_reverse_portals(config: dict[str, Any]) -> None:
    portals = ensure_reverse_portals(config)
    unique = []
    seen_tags = set()
    for portal in portals:
        tag = portal.get("tag")
        if tag in seen_tags:
            continue
        seen_tags.add(tag)
        unique.append(portal)
    config["reverse"]["portals"] = unique


def routes_equal(left: dict[str, Any], right: dict[str, Any]) -> bool:
    return normalize_route(left) == normalize_route(right)


def route_identity(route: dict[str, Any]) -> tuple[object, ...]:
    normalized = normalize_route(route)
    if "ip" in normalized:
        return (
            normalized.get("type", "field"),
            "ip",
            tuple(normalized.get("ip") or []),
            route_target(normalized),
        )
    if "domain" in normalized:
        return (
            normalized.get("type", "field"),
            "domain",
            tuple(normalized.get("domain") or []),
            route_target(normalized),
            tuple(normalized.get("inboundTag") or []),
        )
    return tuple(sorted((key, jsonable_identity(value)) for key, value in normalized.items()))


def route_target(route: dict[str, Any]) -> object:
    if route.get("balancerTag"):
        return ("balancer", route["balancerTag"])
    return route.get("outboundTag")


def ensure_balancers(config: dict[str, Any]) -> list[dict[str, Any]]:
    routing = config.setdefault("routing", {})
    balancers = routing.setdefault("balancers", [])
    if not isinstance(balancers, list):
        raise ValueError("xray config .routing.balancers must be a list")
    return balancers


def apply_balancer(config: dict[str, Any], balancer: dict[str, Any]) -> tuple[int, int]:
    """Return (changed, deleted) for one balancer spec keyed by tag."""
    tag = balancer.get("tag", "")
    if not tag:
        raise ValueError("xray balancer requires a tag")
    state = balancer.get("state", "present")
    balancers = ensure_balancers(config)
    body = deepcopy({key: value for key, value in balancer.items() if key != "state"})
    index = next((i for i, current in enumerate(balancers) if current.get("tag") == tag), None)
    if state == "absent":
        if index is None:
            return 0, 0
        del balancers[index]
        return 0, 1
    if state != "present":
        raise ValueError(f"unsupported balancer state: {state}")
    if index is None:
        balancers.append(body)
        return 1, 0
    if balancers[index] != body:
        balancers[index] = body
        return 1, 0
    return 0, 0


def validate_balancer_references(config: dict[str, Any]) -> None:
    tags = {balancer.get("tag") for balancer in ensure_balancers(config)}
    outbound_tags = {outbound.get("tag") for outbound in ensure_outbounds(config)}
    for rule in ensure_routing_rules(config):
        if rule.get("balancerTag") and rule["balancerTag"] not in tags:
            raise ValueError(f"routing rule references unknown balancer {rule['balancerTag']!r}")
    for balancer in ensure_balancers(config):
        fallback = balancer.get("fallbackTag")
        if fallback and fallback not in outbound_tags:
            raise ValueError(f"balancer {balancer.get('tag')!r} fallback {fallback!r} is not an outbound")


def jsonable_identity(value: Any) -> object:
    if isinstance(value, list):
        return tuple(jsonable_identity(item) for item in value)
    if isinstance(value, dict):
        return tuple(sorted((key, jsonable_identity(item)) for key, item in value.items()))
    return value


def is_service_route(rule: dict[str, Any]) -> bool:
    return rule == API_ROUTE or rule.get("outboundTag") == "dns-out"


def sort_related_route_group(config: dict[str, Any], outbound_tag: str | None) -> bool:
    if not outbound_tag:
        return False
    rules = ensure_routing_rules(config)
    matching = [rule for rule in rules if rule.get("outboundTag") == outbound_tag]
    if len(matching) < 2:
        return False
    ordered = sorted(matching, key=lambda rule: 0 if "domain" in rule else 1)
    service_boundary = first_non_service_index(rules) - 1
    matching_indexes = [index for index, rule in enumerate(rules) if rule.get("outboundTag") == outbound_tag]
    if min(matching_indexes) > service_boundary and matching == ordered:
        return False

    remaining = [rule for rule in rules if rule.get("outboundTag") != outbound_tag]
    insert_at = first_non_service_index(remaining)
    sorted_rules = remaining[:insert_at] + ordered + remaining[insert_at:]
    changed = sorted_rules != rules
    config["routing"]["rules"] = sorted_rules
    return changed


def dict_matches(item: dict[str, Any], match: dict[str, Any]) -> bool:
    return all(item.get(key) == value for key, value in match.items())


def portal_match(portal: dict[str, Any]) -> dict[str, Any]:
    return {key: portal[key] for key in ("tag", "domain") if key in portal}
