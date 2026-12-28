#!/usr/bin/env python3
"""Set [server] keys and drop xray asset entries in XP2P Desired TOML.

The staging file is created outside the watched configuration tree.
"""
import argparse
import json
import os
import re
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser()
parser.add_argument("--config", required=True)
parser.add_argument("--stage-dir", default="/var/tmp")
parser.add_argument("--set", action="append", default=[], help="key=value in [server]")
args = parser.parse_args()

path = Path(args.config)
original = path.read_text()
lines = original.splitlines(keepends=True)

start = next(i for i, line in enumerate(lines) if line.strip() == "[server]")
end = next((i for i in range(start + 1, len(lines)) if lines[i].lstrip().startswith("[")), len(lines))
for item in args.set:
    key, value = item.split("=", 1)
    entry = f"  {key} = {json.dumps(value)}\n"
    for i in range(start + 1, end):
        if re.match(rf"\s*{re.escape(key)}\s*=", lines[i]):
            lines[i] = entry
            break
    else:
        lines.insert(start + 1, entry)
        end += 1

text = "".join(lines)
# Rule data files are refreshed by the host timer: XP2P rejects assets over 64 MiB.
text = re.sub(r"\n*\[\[xray_assets\.files\]\][^\[]*", "\n", text).rstrip("\n") + "\n"

if text == original:
    print("changed=false")
    raise SystemExit(0)

fd, staged = tempfile.mkstemp(dir=args.stage_dir)
with os.fdopen(fd, "w") as handle:
    handle.write(text)
os.chmod(staged, path.stat().st_mode & 0o777)
os.replace(staged, path)
print("changed=true")
