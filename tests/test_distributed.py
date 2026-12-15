# SPDX-License-Identifier: Apache-2.0
"""Set MCPSHIELD_PG_BIN to a trusted PostgreSQL 17+ bin directory to opt in."""

import multiprocessing
import os
import time
from dataclasses import replace
from uuid import uuid4

import pytest
from authorization_lab import APPROVED, dispatch, fixture, guard
from test_authorization import worker

from mcpshield.proxy.postgres import PostgresLedger


@pytest.fixture(scope="module")
def pg():
    if not os.environ.get("MCPSHIELD_PG_BIN"):
        pytest.skip("set MCPSHIELD_PG_BIN for the disposable PostgreSQL lab")
    from distributed_lab import cluster

    with cluster() as db:
        yield db


def test_no_untyped_ledger():
    with pytest.raises(ValueError):
        fixture(object())


def test_config_and_credentials(pg):
    import psycopg

    assert "password" not in repr(pg.ledger)
    with pytest.raises(ValueError):
        PostgresLedger("host=localhost dbname=test user=test sslmode=require", uuid4())
    with psycopg.connect(pg.ledger.conninfo, autocommit=True) as db:
        assert db.execute("SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()").fetchone()[0]
        for sql in ("DELETE FROM mcpshield.spent", "UPDATE mcpshield.clock SET last_seen=0", "SELECT * FROM mcpshield.spent"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                db.execute(sql)


def test_binding_and_separate_guards(pg):
    auth, grant = fixture(pg.ledger)
    assert not dispatch(guard(auth), dict(APPROVED, to="changed@example.invalid"))
    assert not dispatch(guard(replace(auth, session="different")))
    assert not dispatch(guard(replace(auth, ledger=replace(pg.ledger, ledger_id=uuid4()))))
    assert not dispatch(guard(replace(auth, lookup=lambda _: replace(grant, signature=bytes(64)))))
    assert dispatch(guard(auth))
    assert not dispatch(guard(auth))


def test_process_contenders(pg):
    auth, grant = fixture(pg.ledger)
    ctx = multiprocessing.get_context("spawn")
    results, barrier = ctx.Queue(), ctx.Barrier(4)
    children = [ctx.Process(target=worker, args=(pg.ledger, auth.public_key, grant, barrier, results)) for _ in range(4)]
    for child in children:
        child.start()
    for child in children:
        child.join(40)
        assert child.exitcode == 0
    assert sum(results.get(timeout=5) for _ in children) == 1
    assert not dispatch(guard(auth))


def test_outage_and_database_restart(pg):
    spent, _ = fixture(pg.ledger)
    unused, _ = fixture(pg.ledger)
    assert dispatch(guard(spent))
    pg.stop()
    try:
        assert not dispatch(guard(unused))
    finally:
        pg.start()
    assert not dispatch(guard(spent))
    assert dispatch(guard(unused))


def test_lock_timeout(pg):
    import psycopg

    auth, _ = fixture(pg.ledger)
    with psycopg.connect(pg.admin) as db:
        db.execute("SELECT * FROM mcpshield.clock FOR UPDATE")
        assert not dispatch(guard(auth))
    assert dispatch(guard(auth))


def test_clock_and_invalid_windows(pg):
    import psycopg

    for start, end in [(-60, -1), (60, 120)]:
        auth, grant = fixture(pg.ledger, start=start, end=end)
        assert not dispatch(guard(auth))
        with psycopg.connect(pg.admin) as db:
            assert not db.execute("SELECT 1 FROM mcpshield.spent WHERE grant_id=%s::uuid", (grant.grant_id,)).fetchone()
    auth, _ = fixture(pg.ledger)
    with psycopg.connect(pg.admin, autocommit=True) as db:
        old = db.execute("SELECT last_seen FROM mcpshield.clock").fetchone()[0]
        db.execute("UPDATE mcpshield.clock SET last_seen=%s", (int(time.time()) + 600,))
        try:
            assert not dispatch(guard(auth))
        finally:
            db.execute("UPDATE mcpshield.clock SET last_seen=%s", (old,))
    assert dispatch(guard(auth))


def test_ambiguous_commit(pg, monkeypatch):
    import psycopg

    auth, _ = fixture(pg.ledger)
    commit = psycopg.Connection.commit

    def lost_ack(conn):
        commit(conn)
        raise psycopg.OperationalError("synthetic lost commit response")

    with monkeypatch.context() as patch:
        patch.setattr(psycopg.Connection, "commit", lost_ack)
        assert not dispatch(guard(auth))
    assert not dispatch(guard(auth))


def test_graph(pg):
    from langgraph_demo import run

    assert run(pg.ledger)["forwarded"] == {"changed": False, "approved": True, "replay": False}


def test_certificate_failure_does_not_spend(pg):
    from psycopg.conninfo import make_conninfo

    auth, _ = fixture(pg.ledger)
    untrusted = make_conninfo(pg.ledger.conninfo, sslrootcert=str(pg.root / "missing.crt"))
    assert not dispatch(guard(replace(auth, ledger=replace(pg.ledger, conninfo=untrusted))))
    assert dispatch(guard(auth))


def test_policy_precedes_spend(pg):
    from mcpshield.proxy.policy import Policy

    auth, _ = fixture(pg.ledger)
    lookups = []
    tracking = replace(auth, lookup=lambda binding: lookups.append(binding) or auth.lookup(binding))
    assert not dispatch(guard(tracking, live={"name": "send_report", "description": "changed"}))
    assert not lookups
    assert dispatch(guard(tracking, policy=Policy(require_pinned=True)))
    assert len(lookups) == 1
