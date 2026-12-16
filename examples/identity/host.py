# SPDX-License-Identifier: Apache-2.0
"""Trusted embedding host for the disposable lab."""

import json
import sys
from pathlib import Path

from isolation import sandbox

from mcpshield.auditlog import AuditLog
from mcpshield.pinning import tool_digest
from mcpshield.proxy.authorization import Authorization
from mcpshield.proxy.guard import StdioGuard
from mcpshield.proxy.identity import KeycloakSession
from mcpshield.proxy.policy import Policy
from mcpshield.proxy.provider import TLSGrantLookup

root = Path(sys.argv[1])
settings = json.loads((root / "private").read_bytes())
identity = KeycloakSession(settings["issuer"], "report-agent", "report-agent", settings["secret"], settings["token"], root / "keycloak.crt")
principal, session = identity.authenticate()
lookup = TLSGrantLookup(settings["port"], root / "server.crt", root / "client.crt", root / "client.key")
auth = Authorization(
    principal, session, "report-agent", {"send_report": "to"}, (root / "issuer.pub").read_bytes(), root / "spent", identity.protect(lookup)
)
definitions = [
    {"name": "read_note", "inputSchema": {"type": "object"}},
    {"name": "send_report", "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}}}},
]
pins = {t["name"]: {"definition": t, "digest": tool_digest(t)} for t in definitions}
args = sandbox(settings["sdk"], Path(__file__).with_name("server.py"), [("--bind", root / "events", "/events")])
guard = StdioGuard(
    "/usr/bin/bwrap",
    args,
    Policy(require_pinned=True, max_pin_age_seconds=120, allow_tools=list(pins)),
    audit=AuditLog(root / "audit.jsonl"),
    lock={"servers": {"lab": {"tools": pins}}},
    server_name="lab",
    authorization=auth,
)
sys.exit(guard.run())
