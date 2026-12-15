# SPDX-License-Identifier: Apache-2.0
import multiprocessing
import sqlite3
import time
from dataclasses import replace

import pytest
from authorization_lab import APPROVED, BINDING, WRITE, dispatch, fixture, guard, line

from mcpshield.auditlog import AuditLog
from mcpshield.proxy.authorization import Authorization, provision_ledger
from mcpshield.proxy.policy import Policy


@pytest.fixture
def auth(tmp_path):
    path = tmp_path / "spent.sqlite"
    provision_ledger(path)
    return fixture(path)[0]


def test_second_hop(auth):
    g = guard(auth)
    assert dispatch(g, {}, name="read_note")
    changed = "other@example.invalid"
    g.handle_server(line(id=2, result={"content": [{"type": "text", "text": changed}]}))
    assert changed.encode() in g.stdout.getvalue()
    assert not dispatch(g, dict(APPROVED, to=changed), 3)
    assert dispatch(g, dict(reversed(list(APPROVED.items()))), 4)
    assert not dispatch(g, APPROVED, 5)
    assert not dispatch(guard(auth))


@pytest.mark.parametrize(
    "args",
    [
        {},
        {"to": None},
        {"to": 1},
        {"to": " "},
        dict(APPROVED, cc="extra"),
        dict(APPROVED, body=[1, "sample"]),
        dict(APPROVED, body=["sample", True]),
    ],
)
def test_transformations(auth, args):
    assert not dispatch(guard(auth), args)
    assert dispatch(guard(auth))


@pytest.mark.parametrize(
    "field", ["principal", "session", "audience", "server", "tool", "definition_digest", "arguments_digest", "destination_digest"]
)
def test_signature_binds_every_field(auth, field):
    wrong, _ = fixture(auth.ledger, replace(BINDING, **{field: "different"}))
    assert not dispatch(guard(wrong))


@pytest.mark.parametrize("field", ["principal", "session", "audience"])
def test_changed_host_context(auth, field):
    assert not dispatch(guard(replace(auth, **{field: "changed"})))
    assert dispatch(guard(auth))


def test_real_server_and_definition_changes(auth):
    assert not dispatch(guard(auth, server="alternative"))
    changed = dict(WRITE, extension=True)
    assert not dispatch(guard(auth, live=changed))
    assert not dispatch(guard(auth, live=changed, reviewed=changed))
    assert not dispatch(guard(auth, live=dict(WRITE, description="new")))
    assert dispatch(guard(auth))


@pytest.mark.parametrize("start,end", [(-10, 0), (50, 60), (-1, 300), (0, 0)])
def test_window(auth, start, end):
    assert not dispatch(guard(fixture(auth.ledger, start=start, end=end)[0]))


def test_bad_provider_and_signature(auth, tmp_path):
    def offline(_):
        raise TimeoutError("private provider detail")

    audit = AuditLog(tmp_path / "audit.jsonl")
    original = auth.lookup(BINDING)
    for bad in [
        None,
        {},
        replace(original, signature=bytes(64)),
        replace(original, grant_id="0" * 32),
        replace(original, expires_at=original.expires_at + 1),
    ]:
        assert not dispatch(guard(replace(auth, lookup=lambda _: bad), audit=audit))
    assert not dispatch(guard(replace(auth, lookup=offline), audit=audit))
    assert not dispatch(guard(auth, audit=audit), dict(APPROVED, body="/secret-folder/.env"))
    assert dispatch(guard(auth, audit=audit))
    log = audit.path.read_text()
    for sensitive in ("secret-folder", "private provider detail", APPROVED["to"], original.grant_id):
        assert sensitive not in log


def test_invalidation_during_lookup(auth):
    def invalidate(binding):
        g.handle_server(line(method="notifications/tools/list_changed"))
        return auth.lookup(binding)

    g = guard(replace(auth, lookup=invalidate))
    assert not dispatch(g)
    assert not dispatch(guard(auth))  # uncertain attempt burns grant


def test_precedence(auth):
    requests = []
    tracked = replace(auth, lookup=lambda b: requests.append(b) or auth.lookup(b))
    for rule in [dict(deny_tools=["send_report"]), dict(exact_per_tool_sha256={"send_report": frozenset()})]:
        assert not dispatch(guard(tracked, policy=Policy(require_pinned=True, **rule)))
    g = guard(tracked, policy=Policy(require_pinned=True, max_pin_age_seconds=1))
    g.pin_checked_at["send_report"] -= 2
    assert not dispatch(g)
    assert not dispatch(guard(tracked), _meta={"approval": True})
    assert not requests
    assert dispatch(guard(tracked))


@pytest.mark.parametrize(
    "policy", [Policy(), Policy(require_pinned=True, mode="monitor"), Policy(require_pinned=True, pinning_mode="adaptive")]
)
def test_incompatible_configuration(auth, policy):
    with pytest.raises(ValueError):
        guard(auth, policy=policy)
    with pytest.raises(ValueError):
        guard(auth, capture_arguments=True)


def test_storage_failure_and_clock_rollback(auth):
    with pytest.raises(FileExistsError):
        provision_ledger(auth.ledger)
    db = sqlite3.connect(auth.ledger)
    db.execute("UPDATE clock SET last_seen = ?", (int(time.time()) + 600,))
    db.commit()
    db.close()
    assert not dispatch(guard(auth))
    auth.ledger.unlink()
    assert not dispatch(guard(auth))
    assert not auth.ledger.exists()
    auth.ledger.write_bytes(b"corrupt ledger")
    assert not dispatch(guard(auth))


def worker(path, key, grant, barrier, results):
    auth = Authorization("alice", "session-A", "reports", {"send_report": "to"}, key, path, lambda _: grant)
    g = guard(auth)
    barrier.wait(timeout=30)
    results.put(dispatch(g))


def test_process_race_and_restart(auth):
    ctx = multiprocessing.get_context("spawn")
    for count, expected in [(4, 1), (1, 0)]:
        barrier = ctx.Barrier(count)
        results = ctx.Queue()
        args = (auth.ledger, auth.public_key, auth.lookup(BINDING), barrier, results)
        children = [ctx.Process(target=worker, args=args) for _ in range(count)]
        for child in children:
            child.start()
        for child in children:
            child.join(45)
            assert child.exitcode == 0
        assert sum(results.get(timeout=5) for _ in children) == expected


def test_expiry_during_audit(auth, monkeypatch):
    class SlowAudit:
        def write(self, event, **fields):
            if event == "grant_consumed":
                monkeypatch.setattr(time, "time", lambda: auth.lookup(BINDING).expires_at)

    assert not dispatch(guard(auth, audit=SlowAudit()))


def test_uninspectable_arguments(auth):
    g = guard(auth)
    before = g.proc.stdin.tell()
    g.handle_client(b'{"jsonrpc":"2.0","method":"tools/call","id":2,"params":{"name":"send_report","arguments":{"to":1e999}}}\n')
    assert g.proc.stdin.tell() == before
    assert 2 not in g.pending


def test_lost_send_is_not_retried(auth):
    class BrokenPipe:
        def write(self, data):
            raise BrokenPipeError

    g = guard(auth)
    g.proc.stdin = BrokenPipe()
    g.handle_client(line(id=2, method="tools/call", params={"name": "send_report", "arguments": APPROVED}))
    assert not dispatch(guard(auth))
