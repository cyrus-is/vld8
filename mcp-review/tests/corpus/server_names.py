#!/usr/bin/env python3
"""Print the server names in an MCP config's mcpServers map, NUL-separated.

The run_analysis scripts read the names into an array and use each one as a
file name (analysis/<name>.json, tools/<name>.json), in `--server=<name>`, and
in what they print. A name that isn't a plain file name is left out and
reported on stderr, escaped: an empty name would be no filter to the analyzer,
one like '../x' would write outside analysis/, and control characters would go
to the terminal raw. A plain name starts with a letter or digit and holds only
letters, digits, '.', '_' and '-'.

Exit status: 0 when every name is printed; 2 when any name is left out (the
others are still printed); 1 when the config can't be read or has no
mcpServers object.

Usage:
  python3 server_names.py top/config.json
"""

import json
import re
import sys

_PLAIN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*", re.ASCII)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: server_names.py CONFIG", file=sys.stderr)
        return 1
    path = argv[1]
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"error: can't read {path}: {exc}", file=sys.stderr)
        return 1
    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if not isinstance(servers, dict):
        print(f"error: {path} has no mcpServers object", file=sys.stderr)
        return 1
    status = 0
    for name in servers:
        if _PLAIN_NAME.fullmatch(name):
            sys.stdout.write(name + "\0")
        else:
            print(f"  [skip] {ascii(name)}: not a plain file name", file=sys.stderr)
            status = 2
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
