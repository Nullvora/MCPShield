# SPDX-License-Identifier: Apache-2.0
"""Local disposable signed runs and synthetic tools only."""
from __future__ import annotations

import copy
import json
import multiprocessing
import os
import secrets
import sqlite3
import time
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from dataclasses import replace
from uuid import uuid4

import pytest
from authorization_lab import dispatch, guard as signed_guard
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_data_governance import COMPOSE, DIRECTORY, HR, INTERNAL, MARKETING, PUBLIC, call, contract, guard, rule
from test_delegation import ARGS, FIELDS, TOOL, auth_for, child, root

from mcpshield.auditlog import AuditLog, verify
from mcpshield.proxy.delegation import SQLiteDelegationLedger, certificate_digest, provision_delegation_ledger, request_for
from mcpshield.proxy.governance import DataGovernance
from mcpshield.proxy.policy import argument_digest
from mcpshield.proxy.runstate import RunBinding, RunLedger


def provision(folder, data=None, profile=None, *, quarantine=False):
    data = data or contract()
    now = int(time.time())
    binding = RunBinding(uuid4().hex, "human", "session-A", "agent-A", argument_digest(data), now-1, now+300, profile, quarantine)
    key = Ed25519PrivateKey.generate()
    run = RunLedger(folder / "state.db", binding, key.public_key().public_bytes_raw(),
                    key.sign(binding.signing_bytes()), secrets.token_bytes(32))
    run.provision()
    return run


def reopen(run, data=None):
    return DataGovernance(data or contract(), principal="human", root_session="session-A", ledger=run)


def _process_read(run, tool):
    session = reopen(run)
    return session.decide("source", tool["name"], tool, commit=True)


def test_multiprocess_union_and_restart(tmp_path):
    run = provision(tmp_path)
    with ProcessPoolExecutor(max_workers=2, mp_context=multiprocessing.get_context("spawn")) as pool:
        tasks = [pool.submit(_process_read, run, t) for t in (MARKETING, DIRECTORY)]
        assert [t.result(timeout=30) for t in tasks] == [None, None]
    assert run.snapshot().revision == 2
    gov = reopen(replace(run))
    assert gov.exposure == {"marketing", "directory"}
    sink = guard(gov, "sink", [PUBLIC, INTERNAL, COMPOSE])
    assert not call(sink, COMPOSE)
    assert call(sink, INTERNAL, 3)
    assert run.snapshot().revision == 3
    with pytest.raises(FileExistsError):
        run.provision()
    assert reopen(run).exposure == gov.exposure


def test_resume_preserves_exposure_and_revoke_is_terminal(tmp_path):
    run = provision(tmp_path)
    sink = guard(reopen(run), "sink", [PUBLIC, INTERNAL, COMPOSE])
    assert call(guard(reopen(run), "source", [HR, MARKETING, DIRECTORY]), HR)
    with pytest.raises(ValueError):
        run.control("quarantined", expected_revision=0)
    held = run.control("quarantined", expected_revision=1)
    assert not call(sink, INTERNAL)
    assert b"contract_quarantined" in sink.stdout.getvalue()
    run.control("active", expected_revision=held.revision)
    assert not call(sink, PUBLIC, 3)
    assert call(sink, INTERNAL, 4)
    revoked = run.control("revoked", expected_revision=run.snapshot().revision)
    with pytest.raises(ValueError):
        run.control("active", expected_revision=revoked.revision)
    assert not call(guard(reopen(run), "sink", [PUBLIC, INTERNAL, COMPOSE]), INTERNAL)


@pytest.mark.parametrize("field,value", [("principal", "another"), ("origin_actor", "new"),
    ("ledger_id", "f"*32), ("root_session", "forged"), ("contract_digest", "sha256:"+"b"*64), ("issued_at", 1), ("quarantine_on_violation", True)])
def test_binding_tamper(tmp_path, field, value):
    run = provision(tmp_path)
    with pytest.raises(InvalidSignature):
        replace(run, binding=replace(run.binding, **{field: value}))


def test_other_run_and_mutated_policy_cannot_resume(tmp_path):
    run = provision(tmp_path)
    another = tmp_path / "another"
    another.mkdir()
    other = provision(another)
    with pytest.raises(ValueError):
        reopen(replace(other, path=run.path, mac_key=run.mac_key))
    data = copy.deepcopy(contract())
    data["tools"][3]["accepts"].append("hr")
    with pytest.raises(ValueError):
        reopen(run, data)
    with pytest.raises(ValueError):
        reopen(replace(run, mac_key=secrets.token_bytes(32)))
    with pytest.raises(ValueError):
        DataGovernance(contract(), principal="other", root_session="session-A", ledger=run)
    if os.name == "posix":
        assert not run.path.stat().st_mode & 0o077


@pytest.mark.parametrize("cause", ["deleted", "modified", "empty", "locked", "corrupt"])
def test_unavailable_or_unauthenticated_ledger_blocks(tmp_path, cause):
    run = provision(tmp_path)
    g = guard(reopen(run), "sink", [PUBLIC, INTERNAL, COMPOSE])
    if cause == "deleted":
        run.path.unlink()
    elif cause == "corrupt":
        run.path.write_bytes(b"unavailable")
    else:
        with closing(sqlite3.connect(run.path)) as conn:
            if cause == "locked":
                conn.execute("BEGIN IMMEDIATE")
                assert not call(g, PUBLIC)
                return
            if cause == "empty":
                conn.execute("DELETE FROM run_state")
            else:
                conn.execute("UPDATE run_state SET body=?", (b"[]",))
            conn.commit()
    assert not call(g, PUBLIC)
    assert b"contract_evaluation_failed" in g.stdout.getvalue()
    if cause == "deleted":
        assert not run.path.exists()


def test_time_and_audit_metadata(tmp_path, monkeypatch):
    run = provision(tmp_path)
    log = AuditLog(tmp_path / "audit.jsonl", key=secrets.token_bytes(32))
    g = guard(reopen(run), "sink", [PUBLIC, INTERNAL, COMPOSE], audit=log)
    spans = []
    monkeypatch.setattr(g.exporter, "export", spans.append)
    assert call(g, PUBLIC)
    old = run.snapshot().last_seen
    monkeypatch.setattr(time, "time", lambda: old-1)
    assert not call(g, PUBLIC, 3)
    monkeypatch.setattr(time, "time", lambda: run.binding.expires_at)
    assert not call(g, PUBLIC, 4)
    assert "contract_invalid_time" in log.path.read_text()
    assert spans[-1].attributes["mcpshield.contract.digest"] == run.binding.contract_digest
    assert spans[-1].attributes["mcpshield.contract.durable"] is True
    assert verify(log.path, log.key)[0]
    text = log.path.read_text() + json.dumps(spans[-1].attributes)
    for secret in ("synthetic-confidential-CANARY", "session-A", "agent-A", run.binding.ledger_id, run.mac_key.hex()):
        assert secret not in text


def bound_delegation(tmp_path, run, actor="agent-B"):
    path = tmp_path / "grants.db"
    ledger = SQLiteDelegationLedger(path, provision_delegation_ledger(path))
    key = Ed25519PrivateKey.generate()
    scope = request_for("human", "agent-A", "session-A", actor, "session-B", "payments",
                        "lab", "send_report", TOOL, ARGS, FIELDS, run_digest=run.binding.digest).scope_digest
    parent = root(key)
    parent = replace(parent, scope_digest=scope)
    from mcpshield.proxy.delegation import certificate_bytes
    parent = replace(parent, signature=key.sign(certificate_bytes(parent)))
    leaf = child(key, parent, actor=actor, scope_digest=scope, parent_digest=certificate_digest(parent))
    return auth_for(ledger, key, (parent, leaf), actor=actor, run_digest=run.binding.digest), key, parent, leaf


@pytest.mark.parametrize("case", ["allow", "revoke_during_lookup", "wrong_scope", "wrong_actor", "downgrade", "missing_run"])
def test_delegated_dispatch_bound_to_run(tmp_path, case):
    data = contract()
    data["tools"].append(rule("lab", TOOL))
    run = provision(tmp_path, data)
    gov = reopen(run, data)
    auth, key, parent, leaf = bound_delegation(tmp_path, run)
    if case == "wrong_actor":
        auth = replace(auth, origin_actor="agent-X")
    if case == "downgrade":
        auth = replace(auth, run_digest=None)
    if case in ("wrong_actor", "downgrade", "missing_run"):
        with pytest.raises(ValueError):
            signed_guard(auth, live=TOOL, reviewed=TOOL, governance=None if case == "missing_run" else gov)
        return
    if case == "wrong_scope":
        plain = root(key)
        auth = replace(auth, lookup=lambda _: (plain, child(key, plain)))
    if case == "revoke_during_lookup":
        def revoke(_):
            run.control("revoked", expected_revision=0)
            return parent, leaf
        auth = replace(auth, lookup=revoke)
    g = signed_guard(auth, live=TOOL, reviewed=TOOL, governance=gov)
    assert dispatch(g, ARGS) is (case == "allow")
    if case == "allow":
        assert not dispatch(g, ARGS, rid=3)


@pytest.mark.parametrize("reads, denied", [([HR], PUBLIC), ([MARKETING, DIRECTORY], COMPOSE)])
def test_signed_quarantine_at_first_policy_violation(tmp_path, reads, denied):
    run = provision(tmp_path, quarantine=True)
    source = guard(reopen(run), "source", [HR, MARKETING, DIRECTORY])
    for rid, t in enumerate(reads, start=2):
        assert call(source, t, rid)
    before = run.snapshot()
    assert not call(guard(reopen(run), "sink", [PUBLIC, INTERNAL, COMPOSE]), denied)
    held = run.snapshot()
    assert held.status == "quarantined" and held.revision == before.revision + 1
    assert held.exposure == before.exposure
    assert not call(source, HR, 7)
    assert not call(guard(reopen(run), "sink", [PUBLIC, INTERNAL, COMPOSE]), INTERNAL)
    assert run.snapshot() == held
    run.control("active", expected_revision=held.revision)
    assert call(guard(reopen(run), "sink", [PUBLIC, INTERNAL, COMPOSE]), INTERNAL)
    assert run.snapshot().exposure == held.exposure


def test_contract_mandates_grant_on_selected_tool(tmp_path):
    data = contract()
    data["tools"].append(dict(rule("lab", TOOL), requires_grant=True))
    run = provision(tmp_path, data)
    gov = reopen(run, data)
    with pytest.raises(ValueError, match="invocation grant"):
        guard(gov, "lab", [TOOL])
    auth, *_ = bound_delegation(tmp_path, run)
    g = signed_guard(auth, live=TOOL, reviewed=TOOL, governance=gov)
    assert dispatch(g, ARGS)
    assert not dispatch(g, ARGS, rid=3)
    assert run.snapshot().revision == 1


@pytest.mark.parametrize("bad", [None, 1, "false"])
def test_reject_ambiguous_policy_flags(tmp_path, bad):
    data = contract()
    data["tools"][0]["requires_grant"] = bad
    with pytest.raises(ValueError):
        reopen(None, data)
    with pytest.raises(ValueError):
        provision(tmp_path, quarantine=bad)


def test_fresh_guard_and_real_stdio_child_preserve_quarantine(tmp_path):
    from governance_stdio_demo import live
    run = provision(tmp_path, quarantine=True)
    journal = tmp_path / "effects.jsonl"
    log = AuditLog(tmp_path / "audit.jsonl", key=secrets.token_bytes(32))
    with live(reopen(run), "source", [HR, MARKETING, DIRECTORY], journal, log) as source:
        hr = source(HR)["content"][0]["text"]
    with live(reopen(replace(run)), "sink", [PUBLIC, INTERNAL, COMPOSE], journal, log) as sink:
        assert sink(PUBLIC, hr)["isError"]
    with live(reopen(replace(run)), "sink", [PUBLIC, INTERNAL, COMPOSE], journal, log) as sink:
        assert sink(INTERNAL, hr)["isError"]
        assert not journal.exists() or not journal.read_text()
        held = run.snapshot()
        assert held.status == "quarantined"
        run.control("active", expected_revision=held.revision)
        assert not sink(INTERNAL, hr).get("isError")
    assert [json.loads(x)["tool"] for x in journal.read_text().splitlines()] == ["write_internal"]
    assert verify(log.path, log.key)[0] and hr not in log.path.read_text()
