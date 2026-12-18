# SPDX-License-Identifier: Apache-2.0
"""Disposable local stdio MCP fixture. No network or real business data."""
import json
import sys
from pathlib import Path


def definition(name):
    return {"name": name, "inputSchema": {"type": "object", "properties": {"body": {"type": "string"}}}}


def main():
    role, journal = sys.argv[1:]
    names = (["hr_read", "marketing_read", "directory_read"] if role == "source"
             else ["write_public", "write_internal", "send_composed"])
    for raw in sys.stdin:
        request = json.loads(raw)
        if "id" not in request:
            continue
        method = request.get("method")
        if method == "initialize":
            result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "synthetic-governance", "version": "1"}}
        elif method == "tools/list":
            result = {"tools": [definition(name) for name in names]}
        elif method == "tools/call" and request["params"]["name"] in names:
            name = request["params"]["name"]
            if role == "source":
                message = {"hr_read": "synthetic staff count 17", "marketing_read": "public launch Tuesday",
                           "directory_read": "synthetic directory code 4"}[name]
            else:
                with Path(journal).open("a", encoding="utf-8") as f:
                    f.write(json.dumps({"tool": name, "body": request["params"]["arguments"]["body"]}) + "\n")
                message = "synthetic write committed"
            result = {"content": [{"type": "text", "text": message}]}
        else:
            result = {"isError": True, "content": [{"type": "text", "text": "unsupported fixture operation"}]}
        print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)


if __name__ == "__main__":
    main()
