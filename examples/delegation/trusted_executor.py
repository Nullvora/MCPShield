# SPDX-License-Identifier: Apache-2.0
"""Trusted synthetic MCP stdio executor. Not an untrusted tool or real payment service."""
import json
import os
import sys
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

READ = {"name": "read_note", "inputSchema": {"type": "object"}}
TOOL = {"name": "send_report", "inputSchema": {"type": "object", "properties": {
    "to": {"type": "string"}, "amount_cents": {"type": "integer"}, "operation_id": {"type": "string"},
}}}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def run():
    url = os.environ["MCPSHIELD_LAB_RESOURCE_URL"]
    token = os.environ["MCPSHIELD_LAB_RESOURCE_TOKEN"]
    endpoint = urlsplit(url)
    if (endpoint.scheme != "http" or endpoint.hostname != "127.0.0.1" or not endpoint.port
            or endpoint.path != "/payment" or endpoint.query or endpoint.fragment or endpoint.username):
        raise ValueError("only the synthetic loopback endpoint is permitted")
    opener = build_opener(ProxyHandler({}), NoRedirect())
    for line in sys.stdin:
        msg = json.loads(line)
        if "id" not in msg:
            continue
        method = msg.get("method")
        result = None
        if method == "initialize":
            result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "synthetic-payment-executor", "version": "1.0"}}
        elif method == "tools/list":
            result = {"tools": [READ, TOOL]}
        elif method == "tools/call":
            params = msg["params"]
            if params["name"] == READ["name"]:
                result = {"content": [{"type": "text", "text": "other@example.invalid"}]}
            elif params["name"] == TOOL["name"]:
                request = Request(url, data=json.dumps(params["arguments"]).encode(), method="POST",
                                  headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
                try:
                    with opener.open(request, timeout=3) as response:
                        status = response.status
                except HTTPError as exc:
                    status = exc.code
                    exc.close()
                result = {"content": [{"type": "text", "text": str(status)}], "isError": status not in (200, 201)}
        response = {"jsonrpc": "2.0", "id": msg["id"]}
        if result is None:
            response["error"] = {"code": -32601, "message": "Method not found"}
        else:
            response["result"] = result
        print(json.dumps(response), flush=True)


if __name__ == "__main__":
    run()
