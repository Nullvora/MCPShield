# SPDX-License-Identifier: Apache-2.0
"""Run on a disposable TLS cluster; no external credentials or databases."""
import os
from dataclasses import replace
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_delegation import ARGS, attempt, auth_for, child, root, run_race

from mcpshield.proxy.delegation import PostgresDelegationLedger


@pytest.fixture(scope="module")
def backend():
    if not os.environ.get("MCPSHIELD_PG_BIN"):
        pytest.skip("set MCPSHIELD_PG_BIN for disposable TLS PostgreSQL")
    import psycopg
    from distributed_lab import cluster

    with cluster() as pg:
        with psycopg.connect(pg.admin, autocommit=True) as db:
            db.execute("SET ROLE ledger_owner")
            db.execute((Path(__file__).resolve().parents[1] / "examples/delegation/provision.sql").read_text())
            uid = db.execute("SELECT ledger_id FROM mcpshield_delegate.clock").fetchone()[0]
        yield pg, PostgresDelegationLedger(replace(pg.ledger, ledger_id=uid))


def revoke(pg, ledger, cert):
    import psycopg
    with psycopg.connect(pg.admin) as db:
        db.execute("SET LOCAL synchronous_commit=on")
        db.execute("SELECT mcpshield_delegate.revoke_v1(%s,%s)", (ledger.config.ledger_id, UUID(hex=cert.grant_id)))


def test_postgres_replay_and_shared_budget(backend):
    pg, ledger = backend
    key = Ed25519PrivateKey.generate()
    parent = root(key)
    args = dict(ARGS, amount_cents=30_000)
    leaf = child(key, parent, args=args)
    auth = auth_for(ledger, key, (parent, leaf))
    assert attempt(auth, args)
    assert not attempt(auth, args)
    args2 = dict(ARGS, amount_cents=25_000, operation_id="b"*32)
    assert not attempt(auth_for(ledger, key, (parent, child(key, parent, args=args2))), args2)
    args3 = dict(args2, amount_cents=20_000)
    assert attempt(auth_for(ledger, key, (parent, child(key, parent, args=args3))), args3)
    pg.stop()
    pg.start()
    assert not attempt(auth, args)


def test_postgres_transitive_revocation_and_privilege(backend):
    import psycopg
    pg, ledger = backend
    key = Ed25519PrivateKey.generate()
    parent = root(key)
    middle = child(key, parent, actor="agent-M", session="session-M", delegate=True)
    leaf = child(key, middle)
    auth = auth_for(ledger, key, (parent, middle, leaf))
    with psycopg.connect(ledger.config.conninfo, autocommit=True) as db:
        for sql, args in [("DELETE FROM mcpshield_delegate.used", ()),
                          ("SELECT mcpshield_delegate.revoke_v1(%s,%s)", (ledger.config.ledger_id, UUID(hex=parent.grant_id)))]:
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute(sql, args)
    revoke(pg, ledger, middle)
    assert not attempt(auth)


def test_postgres_concurrent_budget_and_replay(backend):
    _, ledger = backend
    key = Ed25519PrivateKey.generate()
    parent = root(key)
    jobs = []
    for i in range(4):
        args = dict(ARGS, amount_cents=30_000, operation_id=f"{i:032x}")
        jobs.append(((parent, child(key, parent, args=args)), args, False))
    assert sum(run_race(ledger, key, jobs)) == 1
    parent = root(key)
    leaf = child(key, parent)
    assert sum(run_race(ledger, key, [((parent, leaf), ARGS, False)]*4)) == 1


def test_postgres_outage_wrong_id_lock_timeout_and_lost_commit(backend, monkeypatch):
    import psycopg
    pg, ledger = backend
    key = Ed25519PrivateKey.generate()
    parent = root(key)
    leaf = child(key, parent)
    auth = auth_for(ledger, key, (parent, leaf))
    assert not attempt(replace(auth, ledger=PostgresDelegationLedger(replace(ledger.config, ledger_id=uuid4()))))
    with psycopg.connect(pg.admin) as db:
        db.execute("SELECT * FROM mcpshield_delegate.clock FOR UPDATE")
        assert not attempt(auth)
    pg.stop()
    try:
        assert not attempt(auth)
    finally:
        pg.start()
    commit = psycopg.Connection.commit
    def lost(conn):
        commit(conn)
        raise psycopg.OperationalError("synthetic lost acknowledgement")
    with monkeypatch.context() as patch:
        patch.setattr(psycopg.Connection, "commit", lost)
        assert not attempt(auth)
    assert not attempt(auth)


def test_postgres_revocation_orders_against_consumption(backend):
    import psycopg
    from concurrent.futures import ThreadPoolExecutor
    pg, ledger = backend
    key = Ed25519PrivateKey.generate()
    parent = root(key)
    leaf = child(key, parent)
    auth = auth_for(ledger, key, (parent, leaf))
    # Hold the serialization lock using an uncommitted revocation. The consume
    # attempt cannot pass while authority is uncertain; after commit it is denied.
    with psycopg.connect(pg.admin) as db:
        db.execute("SELECT mcpshield_delegate.revoke_v1(%s,%s)", (ledger.config.ledger_id, UUID(hex=parent.grant_id)))
        with ThreadPoolExecutor(max_workers=1) as pool:
            assert not pool.submit(attempt, auth).result(timeout=10)
    assert not attempt(auth)
