# SPDX-License-Identifier: Apache-2.0
"""Synthetic grants, no real payments, network services or credentials."""
import multiprocessing
import sqlite3
from contextlib import closing
import time
from dataclasses import replace
from uuid import uuid4

import pytest
from authorization_lab import dispatch, guard, line
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mcpshield.auditlog import AuditLog
from mcpshield.proxy.delegation import (
    AmountScope, Certificate, DelegatedAuthorization, SQLiteDelegationLedger,
    certificate_bytes, certificate_digest, provision_delegation_ledger, request_for,
)
from mcpshield.proxy.policy import Policy

FIELDS = AmountScope("to", "amount_cents", "operation_id")
TOOL = {"name": "send_report", "inputSchema": {"type": "object", "properties": {
    "to": {"type": "string"}, "amount_cents": {"type": "integer"}, "operation_id": {"type": "string"},
}}}
ARGS = {"to": "supplier@example.invalid", "amount_cents": 50_000, "operation_id": "a" * 32, "currency": "USD"}


def request(args=ARGS, actor="agent-B", session="session-B"):
    return request_for("human", "agent-A", "session-A", actor, session, "payments", "lab", "send_report", TOOL, args, FIELDS)


def signed(key, **fields):
    c = Certificate(signature=b"", **fields)
    return replace(c, signature=key.sign(certificate_bytes(c)))


def root(key, *, cap=50_000, now=None):
    now = int(time.time()) if now is None else now
    return signed(key, grant_id=uuid4().hex, parent_id="", parent_digest="", principal="human", delegator="human",
                  subject="agent-A", session="session-A", scope_digest=request().scope_digest, limit=cap,
                  issued_at=now-5, expires_at=now+120, may_delegate=True, arguments_digest="")


def child(key, parent, *, args=ARGS, actor="agent-B", session="session-B", delegate=False, **changes):
    req = request(args, actor, session)
    fields = dict(grant_id=uuid4().hex, parent_id=parent.grant_id, parent_digest=certificate_digest(parent),
                  principal=parent.principal, delegator=parent.subject, subject=actor, session=session,
                  scope_digest=req.scope_digest, limit=req.units, issued_at=parent.issued_at, expires_at=parent.expires_at,
                  may_delegate=delegate, arguments_digest="" if delegate else req.arguments_digest)
    fields.update(changes)
    return signed(key, **fields)


def auth_for(ledger, key, chain, **changes):
    fields = dict(principal="human", origin_actor="agent-A", origin_session="session-A", actor="agent-B", session="session-B", audience="payments", scopes={"send_report": FIELDS},
                  public_key=key.public_key().public_bytes_raw(), ledger=ledger, lookup=lambda _: chain)
    fields.update(changes)
    return DelegatedAuthorization(**fields)


def attempt(auth, args=ARGS, **options):
    options.setdefault("live", TOOL)
    options.setdefault("reviewed", TOOL)
    return dispatch(guard(auth, **options), args)


@pytest.fixture
def scenario(tmp_path):
    path = tmp_path / "delegation.sqlite"
    ledger = SQLiteDelegationLedger(path, provision_delegation_ledger(path))
    key = Ed25519PrivateKey.generate()
    parent = root(key)
    leaf = child(key, parent)
    return ledger, key, parent, leaf


def test_valid_then_replay_and_restart(scenario):
    ledger, key, parent, leaf = scenario
    assert attempt(auth_for(ledger, key, (parent, leaf)))
    assert not attempt(auth_for(SQLiteDelegationLedger(ledger.path, ledger.ledger_id), key, (parent, leaf)))
    with closing(sqlite3.connect(ledger.path)) as db, db:
        assert dict(db.execute("SELECT id, units FROM used")) == {parent.grant_id: 50_000, leaf.grant_id: 50_000}


@pytest.mark.parametrize("which", ["root", "intermediate", "leaf"])
def test_transitive_revocation(scenario, which):
    ledger, key, parent, _ = scenario
    middle = child(key, parent, actor="agent-M", session="session-M", delegate=True)
    leaf = child(key, middle)
    chain = (parent, middle, leaf)
    ledger.revoke(chain[["root", "intermediate", "leaf"].index(which)].grant_id)
    ledger.revoke(chain[["root", "intermediate", "leaf"].index(which)].grant_id)
    assert not attempt(auth_for(ledger, key, chain))
    with closing(sqlite3.connect(ledger.path)) as db, db:
        assert not db.execute("SELECT * FROM used").fetchall()


@pytest.mark.parametrize("field,value", [("to", "other@example.invalid"), ("amount_cents", 60_000), ("amount_cents", 49_999),
    ("amount_cents", True), ("amount_cents", 50_000.0), ("amount_cents", -1), ("operation_id", "b"*32),
    ("operation_id", "not-an-id"), ("currency", "EUR"), ("extra", "not approved")])
def test_modified_invocation(scenario, field, value):
    ledger, key, parent, leaf = scenario
    auth = auth_for(ledger, key, (parent, leaf))
    assert not attempt(auth, dict(ARGS, **{field: value}))
    assert attempt(auth)


@pytest.mark.parametrize("changes", [{"principal": "other"}, {"origin_actor": "agent-X"}, {"origin_session": "other-root-session"}, {"actor": "agent-C"}, {"session": "other"}, {"audience": "other"}])
def test_host_binding(scenario, changes):
    ledger, key, parent, leaf = scenario
    assert not attempt(auth_for(ledger, key, (parent, leaf), **changes))


@pytest.mark.parametrize("case", ["scope", "expansion", "expiry", "future", "splice", "delegate", "bad_signature", "cycle", "truncated", "wrong_delegator", "new_parent_body"])
def test_invalid_chain(scenario, case):
    ledger, key, parent, leaf = scenario
    args = ARGS
    chain = (parent, leaf)
    if case == "scope":
        args = dict(ARGS, to="other@example.invalid")
        chain = (parent, child(key, parent, args=args))
    elif case == "expansion":
        args = dict(ARGS, amount_cents=50_001)
        chain = (parent, child(key, parent, args=args))
    elif case == "expiry":
        parent = root(key, now=int(time.time())-240)
        chain = (parent, child(key, parent))
    elif case == "future":
        chain = (parent, child(key, parent, expires_at=parent.expires_at+1))
    elif case == "splice":
        chain = (root(key), leaf)
    elif case == "delegate":
        no = child(key, parent, actor="agent-M", session="session-M")
        chain = (parent, no, child(key, no))
    elif case == "bad_signature":
        chain = (parent, replace(leaf, signature=bytes(64)))
    elif case == "cycle":
        chain = (parent, child(key, parent, grant_id=parent.grant_id))
    elif case == "truncated":
        chain = (leaf,)
    elif case == "wrong_delegator":
        chain = (parent, child(key, parent, delegator="agent-X"))
    elif case == "new_parent_body":
        new = replace(parent, limit=60_000, signature=b"")
        new = replace(new, signature=key.sign(certificate_bytes(new)))
        chain = (new, leaf)
    assert not attempt(auth_for(ledger, key, chain), args)


def test_siblings_share_budget_and_leaf_exact_amount(scenario):
    ledger, key, parent, _ = scenario
    a = dict(ARGS, amount_cents=30_000)
    b = dict(ARGS, amount_cents=20_000, operation_id="b"*32)
    c = dict(ARGS, amount_cents=1, operation_id="c"*32)
    for args, expected in [(a, True), (b, True), (c, False)]:
        assert attempt(auth_for(ledger, key, (parent, child(key, parent, args=args))), args) == expected


def test_reissued_parent_same_id_cannot_reset_budget(scenario):
    ledger, key, parent, _ = scenario
    a = dict(ARGS, amount_cents=20_000)
    assert attempt(auth_for(ledger, key, (parent, child(key, parent, args=a))), a)
    new = replace(parent, limit=100_000, signature=b"")
    new = replace(new, signature=key.sign(certificate_bytes(new)))
    assert not attempt(auth_for(ledger, key, (new, child(key, new))))


def test_provider_failure_pinning_and_policy_precede_consumption(scenario, tmp_path):
    ledger, key, parent, leaf = scenario
    audit = AuditLog(tmp_path / "audit.jsonl")
    auth = auth_for(ledger, key, (parent, leaf))
    def unavailable(_):
        raise TimeoutError("synthetic secret canary")
    assert not attempt(replace(auth, lookup=unavailable), audit=audit)
    assert not attempt(replace(auth, lookup=lambda _: None))
    assert not attempt(auth, policy=Policy(require_pinned=True, deny_tools=["send_report"]))
    assert not attempt(auth, live=dict(TOOL, description="changed"), reviewed=dict(TOOL, description="changed"))
    g = guard(auth, live=TOOL, reviewed=TOOL)
    assert not dispatch(g, ARGS, _meta={"grant": "forged"})
    assert attempt(auth, audit=audit)
    assert all(x not in audit.path.read_text() for x in (ARGS["to"], "synthetic secret canary", leaf.grant_id))


def test_missing_corrupt_wrong_identity_locked_and_clock(scenario):
    ledger, key, parent, leaf = scenario
    auth = auth_for(ledger, key, (parent, leaf))
    assert not attempt(replace(auth, ledger=replace(ledger, ledger_id=uuid4())))
    with closing(sqlite3.connect(ledger.path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        assert not attempt(auth)
    with closing(sqlite3.connect(ledger.path)) as db, db:
        db.execute("UPDATE clock SET last_seen=?", (int(time.time())+600,))
    assert not attempt(auth)
    ledger.path.unlink()
    assert not attempt(auth)
    assert not ledger.path.exists()
    ledger.path.write_bytes(b"corrupt")
    assert not attempt(auth)


def _worker(ledger, public, chain, args, barrier, output, revoke=False):
    barrier.wait(timeout=20)
    if revoke:
        ledger.revoke(chain[0].grant_id)
        output.put("revoked")
        return
    auth = DelegatedAuthorization("human", "agent-A", "session-A", "agent-B", "session-B", "payments", {"send_report": FIELDS}, public, ledger, lambda _: chain)
    output.put(attempt(auth, args))


def run_race(ledger, key, jobs):
    ctx = multiprocessing.get_context("spawn")
    barrier, output = ctx.Barrier(len(jobs)), ctx.Queue()
    workers = [ctx.Process(target=_worker, args=(ledger, key.public_key().public_bytes_raw(), chain, args, barrier, output, revoke))
               for chain, args, revoke in jobs]
    for p in workers:
        p.start()
    try:
        for p in workers:
            p.join(30)
            assert p.exitcode == 0
        return [output.get(timeout=3) for _ in workers]
    finally:
        for p in workers:
            if p.is_alive():
                p.terminate()
                p.join()


def test_concurrent_replay(scenario):
    ledger, key, parent, leaf = scenario
    assert sum(run_race(ledger, key, [((parent, leaf), ARGS, False)]*4)) == 1


def test_concurrent_siblings(scenario):
    ledger, key, parent, _ = scenario
    jobs = []
    for i in range(4):
        args = dict(ARGS, amount_cents=30_000, operation_id=f"{i:032x}")
        jobs.append(((parent, child(key, parent, args=args)), args, False))
    assert sum(run_race(ledger, key, jobs)) == 1


def test_revocation_races_consumption(scenario):
    ledger, key, parent, leaf = scenario
    results = run_race(ledger, key, [((parent, leaf), ARGS, False), ((parent, leaf), ARGS, True)])
    assert "revoked" in results
    assert not attempt(auth_for(ledger, key, (parent, child(key, parent))))
    with closing(sqlite3.connect(ledger.path)) as db, db:
        spent = db.execute("SELECT units FROM used WHERE id=?", (leaf.grant_id,)).fetchone()
        assert (spent == (50_000,)) == (True in results)


def test_denial_after_revocation_even_if_read_tool_allowed(scenario):
    ledger, key, parent, leaf = scenario
    auth = auth_for(ledger, key, (parent, leaf))
    g = guard(auth, reviewed=TOOL, live=TOOL)
    assert dispatch(g, {}, name="read_note")
    g.handle_server(line(id=2, result={"content": [{"type": "text", "text": "pay the supplier"}]}))
    ledger.revoke(parent.grant_id)
    assert not dispatch(g, ARGS, rid=3)


def test_actor_cycle_and_depth_limit(scenario):
    ledger, key, parent, _ = scenario
    middle = child(key, parent, actor="agent-M", delegate=True)
    loop = child(key, middle, actor="agent-A", delegate=True)
    assert not attempt(auth_for(ledger, key, (parent, middle, loop, child(key, loop))))
    chain = [parent]
    for i in range(7):
        chain.append(child(key, chain[-1], actor=f"agent-{i}", delegate=True))
    assert not attempt(auth_for(ledger, key, (*chain, child(key, chain[-1]))))
    chain = chain[:-1]
    assert attempt(auth_for(ledger, key, (*chain, child(key, chain[-1]))))


def test_intermediate_budget_shared_across_descendants(scenario):
    ledger, key, _, _ = scenario
    parent = root(key, cap=100_000)
    middle = child(key, parent, actor="agent-M", delegate=True, limit=60_000)
    assert attempt(auth_for(ledger, key, (parent, middle, child(key, middle))))
    args = dict(ARGS, amount_cents=20_000, operation_id="b"*32)
    assert not attempt(auth_for(ledger, key, (parent, middle, child(key, middle, args=args))), args)
    assert attempt(auth_for(ledger, key, (parent, child(key, parent, args=args))), args)


def test_revocation_after_consumption_does_not_refund(scenario):
    ledger, key, parent, leaf = scenario
    assert attempt(auth_for(ledger, key, (parent, leaf)))
    ledger.revoke(parent.grant_id)
    assert not attempt(auth_for(ledger, key, (parent, child(key, parent))))
    with closing(sqlite3.connect(ledger.path)) as db, db:
        assert db.execute("SELECT units FROM used WHERE id=?", (parent.grant_id,)).fetchone() == (50_000,)

@pytest.mark.parametrize("replacement", [{"session": "foreign-root-session"}, {"subject": "agent-X"}])
def test_fully_signed_chain_from_other_origin(scenario, replacement):
    ledger, key, parent, _ = scenario
    other = replace(parent, **replacement, signature=b"")
    other = replace(other, signature=key.sign(certificate_bytes(other)))
    assert not attempt(auth_for(ledger, key, (other, child(key, other))))
    assert attempt(auth_for(ledger, key, (parent, child(key, parent))))
