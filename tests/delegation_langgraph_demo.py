# SPDX-License-Identifier: Apache-2.0
"""LangGraph, real guarded stdio child, and authenticated loopback effects. No model/API keys."""
import json
import os
import secrets
import sqlite3
import sys
from contextlib import ExitStack, closing, contextmanager
from importlib.metadata import version
from pathlib import Path
from queue import Queue
from tempfile import TemporaryDirectory
from threading import Thread
from typing import TypedDict

import httpx
from authorization_lab import READ, line
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_delegation import ARGS, TOOL, auth_for, child, root
from test_delegation_resource import module

from mcpshield.auditlog import AuditLog, verify
from mcpshield.drift import file_digest
from mcpshield.pinning import tool_digest
from mcpshield.provenance import sign_lock, verify_signed_lock
from mcpshield.proxy.delegation import SQLiteDelegationLedger, provision_delegation_ledger
from mcpshield.proxy.guard import StdioGuard
from mcpshield.proxy.policy import Policy

EXECUTOR = Path(__file__).resolve().parents[1] / "examples/delegation/trusted_executor.py"


def reviewed_lock(path):
    """Independent, ephemeral fixture signing authority; no automatic production approvals."""
    pins = {t["name"]: {"digest": tool_digest(t), "definition": t} for t in (READ, TOOL)}
    lock_file, sig = path / "reviewed.lock", path / "reviewed.sig"
    private, public = path / "offline.pem", path / "public.pem"
    lock_file.write_text(json.dumps({"lockVersion": 1, "servers": {"lab": {"tools": pins}}}))
    raw = lock_file.read_bytes()
    key = Ed25519PrivateKey.generate()
    fd = os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    public.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo))
    sign_lock(lock_file, private, sig, file_digest(raw))
    private.unlink()
    lock_file.write_bytes(raw + b"\n")
    try:
        verify_signed_lock(lock_file, sig, public)
    except ValueError:
        pass
    else:
        raise RuntimeError("tampered signed lock accepted")
    lock_file.write_bytes(raw)
    verified, digest = verify_signed_lock(lock_file, sig, public)
    if digest != file_digest(raw):
        raise RuntimeError("unexpected reviewed lock digest")
    return verified


@contextmanager
def live_guard(auth, url, token, audit, lock):
    """Real OS pipes and a real child; the trusted executor owns only the lab credential."""
    with ExitStack() as stack:
        r, w = os.pipe()
        incoming = stack.enter_context(os.fdopen(r, "rb"))
        writer = stack.enter_context(os.fdopen(w, "wb"))
        r, w = os.pipe()
        reader = stack.enter_context(os.fdopen(r, "rb"))
        outgoing = stack.enter_context(os.fdopen(w, "wb"))
        env = {"MCPSHIELD_LAB_RESOURCE_URL": url, "MCPSHIELD_LAB_RESOURCE_TOKEN": token}
        if os.name == "nt" and "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        guard = StdioGuard(sys.executable, [str(EXECUTOR)], Policy(require_pinned=True, allow_tools=["read_note", "send_report"]),
                           audit=audit, lock=lock, server_name="lab",
                           stdin=incoming, stdout=outgoing, env=env, authorization=auth)
        replies = Queue()
        exit_codes = []

        def run():
            try:
                exit_codes.append(guard.run())
            finally:
                outgoing.close()

        def pump():
            for raw in reader:
                replies.put(json.loads(raw))

        server = Thread(target=run, daemon=True)
        receiver = Thread(target=pump, daemon=True)
        server.start()
        receiver.start()
        counter = 0

        def rpc(method, params=None):
            nonlocal counter
            counter += 1
            writer.write(line(id=counter, method=method, params=params or {}))
            writer.flush()
            response = replies.get(timeout=10)
            if response.get("id") != counter:
                raise RuntimeError("unexpected response id")
            return response

        try:
            initialized = rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                             "clientInfo": {"name": "delegation-lab", "version": "1.0"}})
            if initialized.get("result", {}).get("protocolVersion") != "2025-11-25":
                raise RuntimeError("initialization failed")
            writer.write(line(method="notifications/initialized"))
            writer.flush()
            listed = rpc("tools/list")["result"]["tools"]
            if listed != [READ, TOOL]:
                raise RuntimeError("reviewed tools unavailable")
            yield rpc
        finally:
            writer.close()
            server.join(timeout=10)
            if server.is_alive() and guard.proc:
                guard.proc.kill()
                server.join(timeout=4)
            receiver.join(timeout=4)
            if server.is_alive() or receiver.is_alive() or exit_codes != [0]:
                raise RuntimeError("lab executor did not exit cleanly")


class State(TypedDict, total=False):
    recipient: str
    changed: str
    approved: str
    replay: str
    duplicate: str
    over_budget: str
    revoked: str


def result_status(response):
    if response.get("error") or response.get("result", {}).get("isError"):
        return "blocked"
    return response["result"]["content"][0]["text"]


def run(path):
    # Disable external tracing before importing the framework.
    os.environ["LANGSMITH_TRACING"] = "false"
    os.environ["LANGCHAIN_TRACING_V2"] = "false"
    from langgraph.graph import END, START, StateGraph

    lock = reviewed_lock(path)
    ledger_path = path / "delegation.sqlite"
    effects_path = path / "effects.sqlite"
    audit_path = path / "audit.jsonl"
    ledger = SQLiteDelegationLedger(ledger_path, provision_delegation_ledger(ledger_path))
    key = Ed25519PrivateKey.generate()
    audit_key = secrets.token_bytes(32)
    audit = AuditLog(audit_path, key=audit_key)
    token = secrets.token_hex(32)
    parent = root(key, cap=100_000)
    leaf = child(key, parent)
    duplicate = child(key, parent)
    small = dict(ARGS, amount_cents=1, operation_id="b"*32)
    over = child(key, parent, args=small)
    revoked_parent = root(key)
    revoked_args = dict(ARGS, operation_id="c"*32)
    revoked_leaf = child(key, revoked_parent, args=revoked_args)
    # The trusted host preconfigures fixed chains. Graph nodes never mint approvals.
    fixed = auth_for(ledger, key, (parent, leaf))
    duplicate_auth = auth_for(ledger, key, (parent, duplicate))
    over_auth = auth_for(ledger, key, (parent, over))
    revoked_auth = auth_for(ledger, key, (revoked_parent, revoked_leaf))

    with module.resource(effects_path, token) as url, httpx.Client(trust_env=False, timeout=3) as client:
        direct = client.post(url, json=ARGS).status_code
        with live_guard(fixed, url, token, audit, lock) as rpc:
            def read(_):
                return {"recipient": rpc("tools/call", {"name": "read_note", "arguments": {}})["result"]["content"][0]["text"]}

            def invoke(rpc, arguments):
                return result_status(rpc("tools/call", {"name": "send_report", "arguments": arguments}))

            def run_fixed(auth, args):
                with live_guard(auth, url, token, audit, lock) as other:
                    return invoke(other, args)

            def changed(state):
                return {"changed": invoke(rpc, dict(ARGS, to=state["recipient"]))}

            def approved(_):
                return {"approved": invoke(rpc, ARGS)}

            def replay(_):
                return {"replay": invoke(rpc, ARGS)}

            def same_effect(_):
                return {"duplicate": run_fixed(duplicate_auth, ARGS)}

            def over_budget(_):
                return {"over_budget": run_fixed(over_auth, small)}

            def revocation(_):
                # Represents a trusted operator action, not a graph/model-granted privilege.
                ledger.revoke(revoked_parent.grant_id)
                return {}

            def revoked(_):
                return {"revoked": run_fixed(revoked_auth, revoked_args)}

            graph = StateGraph(State)
            nodes = [("read_note", read), ("changed_call", changed), ("approved_call", approved),
                     ("replay_call", replay), ("duplicate_call", same_effect), ("budget_call", over_budget),
                     ("operator_revocation", revocation), ("revoked_call", revoked)]
            for name, node in nodes:
                graph.add_node(name, node)
            order = [START, *(name for name, _ in nodes), END]
            for a, b in zip(order, order[1:], strict=False):
                graph.add_edge(a, b)
            result = graph.compile().invoke({})

    decisions = {field: result[field] for field in ("changed", "approved", "replay", "duplicate", "over_budget", "revoked")}
    expected = {"changed": "blocked", "approved": "201", "replay": "blocked", "duplicate": "200",
                "over_budget": "blocked", "revoked": "blocked"}
    with closing(sqlite3.connect(effects_path)) as db:
        effects = db.execute("SELECT operation,cents FROM effects").fetchall()
    with closing(sqlite3.connect(ledger_path)) as db:
        spent = dict(db.execute("SELECT id,units FROM used"))
    intact, _, count = verify(audit_path, key=audit_key)
    log = audit_path.read_text()
    entries = [json.loads(row) for row in log.splitlines()]
    spends = sum(row["event"] == "grant_consumed" for row in entries)
    blocks = sum(row["event"] == "tool_call" and row.get("decision") == "block" for row in entries)
    canaries = sum(value in log for value in (token, ARGS["to"], "other@example.invalid", "session-A", "session-B",
                                              parent.grant_id, revoked_parent.grant_id))
    if (decisions != expected or direct != 401 or effects != [(ARGS["operation_id"], 50_000)]
            or spent != {parent.grant_id: 100_000, leaf.grant_id: 50_000, duplicate.grant_id: 50_000}
            or not intact or count <= 0 or canaries or (spends, blocks) != (2, 4)):
        raise RuntimeError("unexpected synthetic authorization/resource/audit outcome")
    return {"langgraph": version("langgraph"), "stdio": "real child process", "signed_lock_verified": True, "tampered_lock_rejected": True, "decisions": decisions,
            "direct_unauthenticated_status": direct, "effects": len(effects), "effect_minor_units": effects[0][1],
            "budget_spent_minor_units": spent[parent.grant_id], "audit_verified": intact, "audit_records": count,
            "consumed_grants": spends, "blocked_calls": blocks, "audit_canaries": canaries}


if __name__ == "__main__":
    with TemporaryDirectory(prefix="mcpshield-delegation-lab-") as directory:
        print(json.dumps(run(Path(directory)), indent=2))
