# SPDX-License-Identifier: Apache-2.0
"""Local synthetic integration, pinned Keycloak archive and isolated child processes."""

import asyncio
import hashlib
import json
import os
import secrets
import selectors
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from isolation import sandbox
from keycloak_lab import certificate, issue, realm
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from mcpshield.proxy.authorization import Binding, provision_ledger, signing_bytes
from mcpshield.proxy.identity import KeycloakSession
from mcpshield.proxy.policy import argument_digest

ARCHIVE = "dd124787283918bc597628887168333465ee2a811a389e0003569e52be7e487f"
HERE = Path(__file__).resolve().parent
ARGS = {"body": ["sample", 1], "to": "review@example.invalid"}
TOOL = {"name": "send_report", "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}}}}


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def approvals(principal, session, count):
    # Fixed test vector only, prepared before the SDK starts. No signing endpoint.
    key = Ed25519PrivateKey.generate()
    now = int(time.time())
    records = []
    binding = Binding(
        principal,
        session,
        "report-agent",
        "lab",
        "send_report",
        argument_digest(TOOL),
        argument_digest(ARGS),
        argument_digest({"to": ARGS["to"]}),
    )
    for _ in range(count):
        nonce = secrets.token_hex(16)
        signature = key.sign(signing_bytes(binding, nonce, now, now + 240))
        records.append(
            json.dumps(
                {
                    "binding": vars(binding),
                    "grant": {"grant_id": nonce, "issued_at": now, "expires_at": now + 240, "signature": signature.hex()},
                }
            )
        )
    return key.public_key().public_bytes_raw(), records


@contextmanager
def provider(root, sdk, principal, session):
    folder = root / "provider"
    folder.mkdir()
    for file in ("server.key", "server.crt", "client.crt"):
        (folder / file).write_bytes((root / file).read_bytes())
    (folder / "policy").write_text(
        f'permit(principal == User::"{principal}",action == Action::"send_report",resource == Server::"lab") when {{ context.session == {json.dumps(session)} && context.audience == "report-agent" }};'
    )
    args = sandbox(sdk, HERE.parent / "cedar/provider.py", [("--ro-bind", folder, "/provider")], provider=True)
    proc = subprocess.Popen(
        ["/usr/bin/bwrap", *args, "0", "/provider", "/provider/policy", "/provider/approval"],
        stdout=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
        env={},
    )
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout, selectors.EVENT_READ)
            require(sel.select(10), "provider startup timeout")
            port = int(proc.stdout.readline())
        yield port
    finally:
        proc.terminate()
        proc.wait(10)
        proc.stdout.close()


@asynccontextmanager
async def connect(root):
    params = StdioServerParameters(command=sys.executable, args=[str(HERE / "host.py"), str(root)], env={"LAB_CANARY": "host-only"})
    async with stdio_client(params) as (reader, writer), ClientSession(reader, writer) as client:
        await client.initialize()
        listed = await client.list_tools()
        require({t.name for t in listed.tools} == {"read_note", "send_report"}, "reviewed listing mismatch")
        yield client


async def exercise(root, records, rotated, logout):
    def select(record):
        path = root / "provider/next"
        path.write_text(record)
        path.replace(root / "provider/approval")

    select(records[0])
    samples = []
    async with connect(root) as client:
        read = await client.call_tool("read_note", {})
        require(not read.isError and read.content[0].text == "other@example.invalid", "read failed")
        changed = await client.call_tool("send_report", dict(ARGS, to=read.content[0].text))
        require(changed.isError, "redirect allowed")
        for index, record in enumerate(records[:-1]):
            select(record)
            start = time.perf_counter_ns()
            result = await client.call_tool("send_report", ARGS)
            elapsed = (time.perf_counter_ns() - start) / 1e6
            require(not result.isError and result.content[0].text == "accepted", "approved call failed")
            if index >= 5:
                samples.append(elapsed)
        require((await client.call_tool("send_report", ARGS)).isError, "replay allowed")
    new_key, new_records = rotated
    (root / "issuer.pub").write_bytes(new_key)
    async with connect(root) as client:
        select(records[-1])
        require((await client.call_tool("send_report", ARGS)).isError, "unused old-key grant allowed")
        select(new_records[0])
        require(not (await client.call_tool("send_report", ARGS)).isError, "rotation failed")
        select(new_records[1])
        logout()
        require((await client.call_tool("send_report", ARGS)).isError, "logged-out call allowed")
    return samples


def run(root, home, sdk):
    with realm(home, root) as (http, issuer, secret, password):
        tokens = issue(http, issuer, secret, password)
        identity = KeycloakSession(issuer, "report-agent", "report-agent", secret, tokens["access_token"], root / "keycloak.crt")
        principal, session = identity.authenticate()
        pub, records = approvals(principal, session, 106)
        rotated = approvals(principal, session, 2)
        certificate(root, "client", "clientAuth")
        certificate(root, "server")
        (root / "events").touch()
        (root / "issuer.pub").write_bytes(pub)
        provision_ledger(root / "spent")

        def logout():
            result = http.post(
                issuer + "/protocol/openid-connect/logout", auth=("report-agent", secret), data={"refresh_token": tokens["refresh_token"]}
            )
            require(result.status_code == 204, "logout failed")
            try:
                identity.authenticate()
            except PermissionError:
                return
            raise RuntimeError("session remained active")

        with provider(root, sdk, principal, session) as port:
            (root / "private").write_text(
                json.dumps({"issuer": issuer, "secret": secret, "token": tokens["access_token"], "sdk": str(sdk), "port": port})
            )
            samples = asyncio.run(asyncio.wait_for(exercise(root, records, rotated, logout), timeout=90))
        events = (root / "events").read_text().splitlines()
        require(events == ["write"] * 106, "server execution count mismatch")
        audit = (root / "audit.jsonl").read_text()
        entries = [json.loads(row) for row in audit.splitlines()]
        blocked = [row for row in entries if row.get("event") == "tool_call" and row.get("decision") == "block"]
        require(len(blocked) == 4, "expected four guard denials")
        for private in (tokens["access_token"], secret, session, ARGS["to"], "other@example.invalid"):
            require(private not in audit, "sensitive audit value")
        print(
            json.dumps(
                {
                    "keycloak": "26.8.2",
                    "writes": len(events),
                    "guard_denials": len(blocked),
                    "redirect_replay_old_key_logout": "withheld",
                    "audit_sensitive_canaries": 0,
                    "round_trip_ms": [round(t, 3) for t in samples],
                    "warmups": 5,
                    "samples": len(samples),
                    "median_ms": round(statistics.median(samples), 3),
                    "p95_ms": round(sorted(samples)[94], 3),
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    os.umask(0o077)
    archive = Path(sys.argv[1])
    sdk = Path(sys.argv[2]).resolve()
    with archive.open("rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == ARCHIVE, "wrong Keycloak archive")
        f.seek(0)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with tarfile.open(fileobj=f) as bundle:
                bundle.extractall(root, filter="data")
            run(root, root / "keycloak-26.8.2", sdk)
