# SPDX-License-Identifier: Apache-2.0
"""Synthetic issuer and stdio harness. Never use this fixture as an approval provider."""

import io
import json
import secrets
import time
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mcpshield.pinning import tool_digest
from mcpshield.proxy.authorization import Authorization, Binding, Grant, signing_bytes
from mcpshield.proxy.guard import StdioGuard
from mcpshield.proxy.policy import Policy, argument_digest

READ = {"name": "read_note", "inputSchema": {"type": "object"}}
WRITE = {"name": "send_report", "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}}}}
APPROVED = {"to": "review@example.invalid", "body": ["sample", 1]}
BINDING = Binding(
    "alice",
    "session-A",
    "reports",
    "lab",
    "send_report",
    argument_digest(WRITE),
    argument_digest(APPROVED),
    argument_digest({"to": APPROVED["to"]}),
)


def fixture(path, binding=BINDING, start=0, end=120):
    key = Ed25519PrivateKey.generate()
    grant = sign_fixture(key, binding, start, end)
    return Authorization(
        "alice", "session-A", "reports", {"send_report": "to"}, key.public_key().public_bytes_raw(), path, lambda _: grant
    ), grant


def sign_fixture(key, binding=BINDING, start=0, end=120):
    now = int(time.time())
    nonce = secrets.token_hex(16)
    return Grant(nonce, now + start, now + end, key.sign(signing_bytes(binding, nonce, now + start, now + end)))


def line(**message):
    return (json.dumps({"jsonrpc": "2.0", **message}) + "\n").encode()


def guard(auth, *, policy=None, live=WRITE, reviewed=WRITE, audit=None, server="lab", **options):
    pins = {t["name"]: {"digest": tool_digest(t), "definition": t} for t in (READ, reviewed)}
    g = StdioGuard(
        "synthetic",
        [],
        policy or Policy(require_pinned=True),
        audit=audit,
        server_name=server,
        lock={"servers": {server: {"tools": pins}}},
        stdin=io.BytesIO(),
        stdout=io.BytesIO(),
        authorization=auth,
        **options,
    )
    g.proc = SimpleNamespace(stdin=io.BytesIO())
    g.handle_client(line(id=1, method="tools/list"))
    g.handle_server(line(id=1, result={"tools": [READ, live]}))
    return g


def dispatch(g, args=APPROVED, rid=2, name="send_report", **extra):
    before = g.proc.stdin.tell()
    g.handle_client(line(id=rid, method="tools/call", params={"name": name, "arguments": args, **extra}))
    sent = g.proc.stdin.getvalue()[before:]
    if sent:
        assert json.loads(sent)["params"]["arguments"] == args
        return True
    reply = json.loads(g.stdout.getvalue().splitlines()[-1])
    assert "error" in reply or reply["result"]["isError"]
    return False
