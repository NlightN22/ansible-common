#!/usr/bin/env python3
"""Set the Keycloak identity provider in XP2P server Desired TOML.

The client secret comes from XP2P_IDP_SECRET. The staging file is created
outside the watched configuration tree.
"""
import argparse
import json
import os
import re
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser()
for name in ("config", "instance-id", "endpoint", "client-id"):
    parser.add_argument("--" + name, required=True)
parser.add_argument("--stage-dir", default="/var/tmp")
args = parser.parse_args()

path = Path(args.config)
original = path.read_text()
kept, skip = [], False
for line in original.splitlines():
    header = re.match(r"\s*\[+([^\]]+)\]+", line)
    if header:
        skip = header.group(1).strip().startswith("server.identity_provider")
    if not skip:
        kept.append(line)
q = json.dumps
text = "\n".join(kept).rstrip("\n") + "\n\n" + "\n".join([
    "[server.identity_provider]",
    "  instance_id = " + q(args.instance_id),
    '  kind = "scim"',
    "  secret = " + q(os.environ["XP2P_IDP_SECRET"]),
    "",
    "[server.identity_provider.scim]",
    "  endpoint = " + q(args.endpoint),
    "  client_id = " + q(args.client_id),
]) + "\n"


def meaning(value):  # ignore the layout XP2P chooses when it rewrites the file
    return sorted(re.sub(r"[\s'\"]", "", line) for line in value.splitlines() if line.strip())


if meaning(text) == meaning(original):
    print("changed=false")
    raise SystemExit(0)
fd, staged = tempfile.mkstemp(dir=args.stage_dir)
with os.fdopen(fd, "w") as handle:
    handle.write(text)
os.chmod(staged, path.stat().st_mode & 0o777)
os.replace(staged, path)
print("changed=true")
