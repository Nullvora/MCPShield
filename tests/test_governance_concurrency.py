# SPDX-License-Identifier: Apache-2.0
"""Single-host concurrent stdio guards; controlled revocation before reservation."""
import json
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from threading import Barrier, Event
from unittest.mock import patch

import pytest
from benchmark_data_governance import journal_rows
from governance_stdio_demo import live
from test_data_governance import COMPOSE, DIRECTORY, HR, INTERNAL, MARKETING, PUBLIC
from test_runstate import provision, reopen

from mcpshield.auditlog import AuditLog, verify
from mcpshield.proxy.runstate import RunLedger


def parallel(pool, operations):
    # One client thread per live RPC connection: the fixture is not a multiplexed client.
    start = Barrier(len(operations))

    def invoke(operation):
        start.wait(timeout=15)
        return operation()

    tasks = [pool.submit(invoke, operation) for operation in operations]
    return [task.result(timeout=25) for task in tasks]


@pytest.mark.parametrize("workers", [2, 4])
def test_concurrent_effects_and_revocation_before_reservation(tmp_path, workers):
    run = provision(tmp_path)
    logs = []
    key = b"synthetic-concurrency-audit-only"
    source_tools, sink_tools = [HR, MARKETING, DIRECTORY], [PUBLIC, INTERNAL, COMPOSE]

    def child(stack, role, index):
        journal = tmp_path / f"{role}-{index}-journal.jsonl"
        log = AuditLog(tmp_path / f"{role}-{index}-audit.jsonl", key=key)
        logs.append(log)
        client = stack.enter_context(live(reopen(run), role, source_tools if role == "source" else sink_tools, journal, log))
        return client, journal

    with ExitStack() as stack, ThreadPoolExecutor(max_workers=workers) as pool:
        sources = [child(stack, "source", i)[0] for i in range(workers)]
        sinks = [child(stack, "sink", i) for i in range(workers)]
        # Two disjoint domains that are individually permitted to the composed sink.
        values = parallel(pool, [lambda i=i: sources[i]((MARKETING, DIRECTORY)[i % 2]) for i in range(workers)])
        assert all(not value.get("isError") for value in values)
        before = run.snapshot()
        assert before.exposure == {"marketing", "directory"}
        assert before.revision == workers
        # Concurrent positive and negative controls, independently verified at each child.
        body = "synthetic summary without literal source values"
        selected = [INTERNAL if i % 2 == 0 else COMPOSE for i in range(workers)]
        results = parallel(pool, [lambda i=i: sinks[i][0](selected[i], body) for i in range(workers)])
        expected = [[{"tool": "write_internal", "body": body}] if i % 2 == 0 else [] for i in range(workers)]
        assert [not r.get("isError") for r in results] == [i % 2 == 0 for i in range(workers)]
        assert [journal_rows(journal) for _, journal in sinks] == expected
        active = run.snapshot()
        assert active.revision == workers + workers // 2
        assert active.exposure == before.exposure

        # Instrument only the test: pause each otherwise-authorized call AFTER its real
        # preflight transaction, but BEFORE the real final reservation. No policy result is stubbed.
        preflight = Barrier(workers + 1)
        release = Event()
        original = RunLedger.check

        def pause(self, evaluate, reads, *, commit):
            reason = original(self, evaluate, reads, commit=commit)
            if self.binding.digest == run.binding.digest and not commit and reason is None:
                preflight.wait(timeout=15)
                if not release.wait(timeout=15):
                    raise RuntimeError("test did not release preflight")
            return reason

        with patch.object(RunLedger, "check", pause):
            pending = [pool.submit(client, INTERNAL, "revocation race") for client, _ in sinks]
            try:
                preflight.wait(timeout=15)
                with pytest.raises(ValueError):
                    run.control("revoked", expected_revision=active.revision - 1)
                revoked = run.control("revoked", expected_revision=active.revision)
                assert revoked.revision == active.revision + 1
                assert revoked.exposure == active.exposure
            finally:
                release.set()
            raced = [future.result(timeout=25) for future in pending]
        assert all(r.get("isError") and "contract_revoked" in r["content"][0]["text"] for r in raced)
        assert [journal_rows(journal) for _, journal in sinks] == expected

        # The existing guards and a newly started guard see terminal revocation.
        denied = parallel(pool, [lambda i=i: sinks[i][0](INTERNAL, "after revocation") for i in range(workers)])
        assert all(r.get("isError") and "contract_revoked" in r["content"][0]["text"] for r in denied)
        assert [journal_rows(journal) for _, journal in sinks] == expected
        fresh, journal = child(stack, "sink", "restart")
        assert fresh(INTERNAL, "restart after revocation")["isError"]
        assert not journal_rows(journal)
        assert run.snapshot() == revoked
        with pytest.raises(ValueError):
            run.control("active", expected_revision=revoked.revision)
    for log in logs:
        assert verify(log.path, key=key)[0]
        # Test only selected raw canaries, not general noninterference.
        text = log.path.read_text(encoding="utf-8")
        assert all(json.dumps(value["content"][0]["text"])[1:-1] not in text for value in values)
        assert body not in text and "revocation race" not in text
