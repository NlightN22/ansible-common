from __future__ import annotations

import argparse
import json
import uuid
import os
import sys
from pathlib import Path

from .client import ThreeXUIClient, ThreeXUIClientConfig, ThreeXUIError, generate_password
from .model import load_star_model, star_summary
from .xray import apply_xray_state, find_reverse_portal, find_route


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "model-summary":
        print_json(star_summary(load_star_model(Path(args.model))))
        return 0

    client = make_client(args)
    try:
        client.login()
        return run_command(args, client)
    except ThreeXUIError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Manage 3x-ui panel clients through REST API.")
    parser.add_argument("--panel-url", default=os.getenv("THREE_X_UI_PANEL_URL"))
    parser.add_argument("--username", default=os.getenv("THREE_X_UI_USERNAME"))
    parser.add_argument("--password", default=os.getenv("THREE_X_UI_PASSWORD"))
    parser.add_argument("--verify-tls", action="store_true")
    parser.add_argument("--use-env-proxy", action="store_true")
    parser.add_argument("--timeout", type=int, default=10)

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("login-check")

    inbounds = subparsers.add_parser("inbounds")
    inbounds.add_argument("--json", action="store_true")

    clients = subparsers.add_parser("clients")
    clients.add_argument("--inbound-id", type=int, required=True)
    clients.add_argument("--json", action="store_true")

    stats = subparsers.add_parser("stats")
    stats.add_argument("--inbound-id", type=int, required=True)
    stats.add_argument("--json", action="store_true")

    fallback = subparsers.add_parser("fallback")
    fallback_subparsers = fallback.add_subparsers(dest="fallback_command", required=True)
    fallback_list = fallback_subparsers.add_parser("list")
    fallback_list.add_argument("--inbound-id", type=int, required=True)
    fallback_set_dest = fallback_subparsers.add_parser("set-dest")
    fallback_set_dest.add_argument("--inbound-id", type=int, required=True)
    fallback_set_dest.add_argument("--old-dest", required=True)
    fallback_set_dest.add_argument("--new-dest", required=True)
    fallback_set_dest.add_argument("--check", action="store_true")

    xray_config = subparsers.add_parser("xray-config")
    xray_config.add_argument("--json", action="store_true")

    route = subparsers.add_parser("route")
    route_subparsers = route.add_subparsers(dest="route_command", required=True)
    route_list = route_subparsers.add_parser("list")
    route_list.add_argument("--outbound-tag")
    route_list.add_argument("--json", action="store_true")
    route_add = route_subparsers.add_parser("add")
    route_add.add_argument("--outbound-tag", required=True)
    route_add.add_argument("--inbound-tag", action="append")
    route_add.add_argument("--domain", action="append")
    route_add.add_argument("--ip", action="append")
    route_add.add_argument("--check", action="store_true")
    route_delete = route_subparsers.add_parser("delete")
    route_delete.add_argument("--outbound-tag", required=True)
    route_delete.add_argument("--domain", action="append")
    route_delete.add_argument("--ip", action="append")
    route_delete.add_argument("--check", action="store_true")

    reverse = subparsers.add_parser("reverse")
    reverse_subparsers = reverse.add_subparsers(dest="reverse_command", required=True)
    reverse_list = reverse_subparsers.add_parser("list")
    reverse_list.add_argument("--tag")
    reverse_list.add_argument("--domain")
    reverse_list.add_argument("--json", action="store_true")
    reverse_add = reverse_subparsers.add_parser("add")
    reverse_add.add_argument("--tag", required=True)
    reverse_add.add_argument("--domain", required=True)
    reverse_add.add_argument("--check", action="store_true")
    reverse_delete = reverse_subparsers.add_parser("delete")
    reverse_delete.add_argument("--tag", required=True)
    reverse_delete.add_argument("--domain")
    reverse_delete.add_argument("--cascade", action="store_true")
    reverse_delete.add_argument("--check", action="store_true")

    xray_apply = subparsers.add_parser("xray-apply")
    xray_apply.add_argument("--spec", required=True)
    xray_apply.add_argument("--check", action="store_true")
    xray_apply.add_argument("--no-restart", action="store_true")

    add = subparsers.add_parser("add-trojan")
    add.add_argument("--inbound-id", type=int, required=True)
    add.add_argument("--email", required=True)
    add.add_argument("--password", dest="client_password")
    add.add_argument("--comment", default="managed by infra-ansible")

    add_vless = subparsers.add_parser("add-vless")
    add_vless.add_argument("--inbound-id", type=int, required=True)
    add_vless.add_argument("--email", required=True)
    add_vless.add_argument("--id", dest="client_id")
    add_vless.add_argument("--flow", default="")
    add_vless.add_argument("--comment", default="managed by infra-ansible")

    delete = subparsers.add_parser("delete")
    delete.add_argument("--inbound-id", type=int, required=True)
    delete.add_argument("--email", required=True)

    comment = subparsers.add_parser("update-comment")
    comment.add_argument("--inbound-id", type=int, required=True)
    comment.add_argument("--email", required=True)
    comment.add_argument("--comment", default="managed by infra-ansible")

    model = subparsers.add_parser("model-summary")
    model.add_argument("--model", required=True)

    return parser


def make_client(args: argparse.Namespace) -> ThreeXUIClient:
    missing = [
        name
        for name in ("panel_url", "username", "password")
        if not getattr(args, name, None)
    ]
    if missing:
        raise SystemExit(f"missing required connection options: {', '.join(missing)}")
    return ThreeXUIClient(
        ThreeXUIClientConfig(
            panel_url=args.panel_url,
            username=args.username,
            password=args.password,
            verify_tls=args.verify_tls,
            timeout=args.timeout,
            use_env_proxy=args.use_env_proxy,
        )
    )


def run_command(args: argparse.Namespace, client: ThreeXUIClient) -> int:
    if args.command == "login-check":
        print("login_ok")
        return 0
    if args.command == "inbounds":
        print_inbounds(client.get_inbounds(), args.json)
        return 0
    if args.command == "clients":
        print_clients(client.get_clients(args.inbound_id), args.json)
        return 0
    if args.command == "stats":
        print_json(client.get_client_stats(args.inbound_id)) if args.json else print_stats(client.get_client_stats(args.inbound_id))
        return 0
    if args.command == "fallback":
        return run_fallback_command(args, client)
    if args.command == "xray-config":
        print_json(client.get_xray_config())
        return 0
    if args.command == "route":
        return run_route_command(args, client)
    if args.command == "reverse":
        return run_reverse_command(args, client)
    if args.command == "xray-apply":
        return run_xray_apply(args, client)
    if args.command == "add-trojan":
        password = args.client_password or generate_password()
        client.add_trojan_client(args.inbound_id, args.email, password, comment=args.comment)
        print_json({"email": args.email, "password": password, "added": True})
        return 0
    if args.command == "add-vless":
        client_id = args.client_id or str(uuid.uuid4())
        client.add_vless_client(args.inbound_id, args.email, client_id, flow=args.flow, comment=args.comment)
        print_json({"email": args.email, "id": client_id, "added": True})
        return 0
    if args.command == "delete":
        deleted = client.delete_client(args.inbound_id, args.email)
        print_json({"email": args.email, "deleted": deleted})
        return 0
    if args.command == "update-comment":
        updated = client.update_client_comment(args.inbound_id, args.email, args.comment)
        print_json({"email": args.email, "updated": updated})
        return 0
    raise SystemExit(f"unsupported command: {args.command}")


def run_fallback_command(args: argparse.Namespace, client: ThreeXUIClient) -> int:
    if args.fallback_command == "list":
        print_json(client.get_inbound_fallbacks(args.inbound_id))
        return 0

    current = client.get_inbound_fallbacks(args.inbound_id)
    changed = sum(1 for fallback in current if fallback.get("dest") == args.old_dest)
    if changed and not args.check:
        changed = client.set_inbound_fallback_dest(args.inbound_id, args.old_dest, args.new_dest)
    print_json(
        {
            "inbound_id": args.inbound_id,
            "old_dest": args.old_dest,
            "new_dest": args.new_dest,
            "changed": changed > 0,
            "matched_fallbacks": changed,
            "check": args.check,
        }
    )
    return 0


def run_route_command(args: argparse.Namespace, client: ThreeXUIClient) -> int:
    config = client.get_xray_config()
    if args.route_command == "list":
        match = {"outboundTag": args.outbound_tag} if args.outbound_tag else {}
        print_json(find_route(config, match) if args.json else find_route(config, match))
        return 0

    route = route_from_args(args)
    state = "absent" if args.route_command == "delete" else "present"
    result = apply_xray_state(config, routes=[route | {"state": state}])
    changed = any(result.values())
    if changed and not args.check:
        client.save_xray_config(config, restart=True)
    print_json(result | {"changed": changed, "check": args.check})
    return 0


def run_reverse_command(args: argparse.Namespace, client: ThreeXUIClient) -> int:
    config = client.get_xray_config()
    if args.reverse_command == "list":
        print_json(find_reverse_portal(config, args.tag, args.domain))
        return 0

    portal = {"tag": args.tag, "domain": getattr(args, "domain", None) or args.tag}
    if args.reverse_command == "delete":
        portal["state"] = "absent"
        portal["cascade"] = args.cascade
    result = apply_xray_state(config, reverse_portals=[portal])
    changed = any(result.values())
    if changed and not args.check:
        client.save_xray_config(config, restart=True)
    print_json(result | {"changed": changed, "check": args.check})
    return 0


def run_xray_apply(args: argparse.Namespace, client: ThreeXUIClient) -> int:
    spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    config = client.get_xray_config()
    result = apply_xray_state(
        config,
        routes=spec.get("routes", []),
        reverse_portals=spec.get("reverse_portals", []),
        outbounds=spec.get("outbounds", []),
        dns=spec.get("dns"),
        inbounds=spec.get("inbounds", []),
        balancers=spec.get("balancers", []),
        observatory=spec.get("observatory"),
    )
    changed = any(result.values())
    if changed and not args.check:
        client.save_xray_config(config, restart=not args.no_restart)
    status = client.get_server_status() if changed and not args.check and not args.no_restart else {}
    print_json(result | {"changed": changed, "check": args.check, "status": status})
    return 0


def route_from_args(args: argparse.Namespace) -> dict[str, object]:
    route: dict[str, object] = {"type": "field", "outboundTag": args.outbound_tag}
    if args.inbound_tag:
        route["inboundTag"] = args.inbound_tag
    if args.domain:
        route["domain"] = args.domain
    if args.ip:
        route["ip"] = args.ip
    return route


def print_inbounds(inbounds: list[dict], as_json: bool) -> None:
    if as_json:
        print_json(inbounds)
        return
    for inbound in inbounds:
        print("\t".join(str(inbound.get(key, "")) for key in ("id", "tag", "protocol", "port", "remark")))


def print_clients(clients: list[dict], as_json: bool) -> None:
    if as_json:
        print_json(clients)
        return
    for item in clients:
        print("\t".join(str(item.get(key, "")) for key in ("email", "enable", "subId", "totalGB", "expiryTime")))


def print_stats(stats: list[dict]) -> None:
    for item in stats:
        print("\t".join(str(item.get(key, "")) for key in ("email", "enable", "up", "down", "allTime", "lastOnline")))


def print_json(data: object) -> None:
    print(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    raise SystemExit(main())
