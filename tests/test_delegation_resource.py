# SPDX-License-Identifier: Apache-2.0
"""Verify effects at an authenticated synthetic resource, not just guard decisions."""
import importlib.util
import json
import secrets
import sqlite3
from contextlib import closing
from pathlib import Path

import httpx
from authorization_lab import guard, line
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_delegation import ARGS, TOOL, auth_for, child, root

from mcpshield.proxy.delegation import SQLiteDelegationLedger, provision_delegation_ledger

spec = importlib.util.spec_from_file_location("synthetic_resource", Path(__file__).resolve().parents[1] / "examples/delegation/resource.py")
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_guard_and_authenticated_resource(tmp_path):
    ledger_path = tmp_path / "delegation.sqlite"
    effect_path = tmp_path / "effects.sqlite"
    ledger = SQLiteDelegationLedger(ledger_path, provision_delegation_ledger(ledger_path))
    key = Ed25519PrivateKey.generate()
    parent = root(key, cap=150_000)
    secret = secrets.token_hex(32)

    with module.resource(effect_path, secret) as url, httpx.Client(trust_env=False, timeout=3) as client:
        assert client.post(url, json=ARGS).status_code == 401
        assert client.post(url, json=ARGS, headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert client.post(url, content=b"not json").status_code == 401
        assert client.post(url, content=b"not json", headers={"Authorization": f"Bearer {secret}"}).status_code == 400

        def execute(chain, args=ARGS):
            g = guard(auth_for(ledger, key, chain), reviewed=TOOL, live=TOOL)
            offset = g.proc.stdin.tell()
            g.handle_client(line(id=2, method="tools/call", params={"name": "send_report", "arguments": args}))
            forwarded = g.proc.stdin.getvalue()[offset:]
            if not forwarded:
                return None
            # This trusted boundary, not the agent, adds the resource credential.
            return client.post(url, json=json.loads(forwarded)["params"]["arguments"],
                               headers={"Authorization": f"Bearer {secret}"}).status_code

        leaf = child(key, parent)
        assert execute((parent, leaf), dict(ARGS, amount_cents=49_999)) is None
        assert execute((parent, leaf)) == 201
        assert execute((parent, leaf)) is None
        assert execute((parent, child(key, parent))) == 200  # new grant, same resource operation
        altered = dict(ARGS, amount_cents=25_000)
        assert execute((parent, child(key, parent, args=altered)), altered) == 409
        ledger.revoke(parent.grant_id)
        new = dict(ARGS, operation_id="b"*32, amount_cents=1)
        assert execute((parent, child(key, parent, args=new)), new) is None
        with closing(sqlite3.connect(effect_path)) as db, db:
            assert db.execute("SELECT operation,cents FROM effects").fetchall() == [(ARGS["operation_id"], 50_000)]
        with closing(sqlite3.connect(ledger_path)) as db, db:
            assert db.execute("SELECT units FROM used WHERE id=?", (parent.grant_id,)).fetchone() == (125_000,)
