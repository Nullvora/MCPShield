# One grant across multiple guards

This opt-in Python integration stores spent IDs on one PostgreSQL 17+ primary. SQLite remains available for a local guard. The same signed ID must always reach the same ledger, including after restarts, key rotation and deployment changes.

## Run the local experiment

Use a disposable Linux host as an unprivileged user with Python 3.12, PostgreSQL 17 server binaries, OpenSSL 3, loopback TCP and a writable /tmp. Run from this revision's root in a clean shell without tracing, telemetry or database environment overrides. No model, production DSN, cloud account or email service is required.

```sh
set -eu
git rev-parse HEAD
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install '.[postgres]' -r examples/distributed/requirements.txt
python -m pip check
export MCPSHIELD_PG_BIN=/usr/lib/postgresql/17/bin
python -I -m pytest -q tests/test_distributed.py
python tests/langgraph_demo.py
python tests/benchmark_distributed.py
```

Adjust the binary directory to the trusted installation. Each command starts a new private cluster with random credentials and a temporary certificate. Only TLS on 127.0.0.1 with SCRAM authentication is accepted. The outage test stops and starts only the disposable instance. Expect 11 passes with zero skips. Without MCPSHIELD_PG_BIN the normal suite skips the database cases.

LangGraph runs a deterministic read, redirected write, original write and replay through two StdioGuard instances on memory streams. A synthetic issuer prepares one fixed approval before the graph starts. The graph cannot request a new grant. Expect changed=false, approved=true, replay=false, two block events, one consumption event and zero selected audit canaries. Separate tests race four spawned Python processes and require exactly one forwarding. The lost-acknowledgement test injects a client error after an actual commit. These observations cover dispatch, not downstream delivery.

## Operator setup

Install the postgres extra on trusted hosts. Use a dedicated database with durable storage and fsync enabled. Create a non-login schema owner with CREATE on the database and an unprivileged mcpshield_guard login using the organization's credential manager. Restrict database access to guard hosts. Run [provision.sql](provision.sql) once as the schema owner with psql and ON_ERROR_STOP enabled. Record the returned UUID in protected configuration independently of the DSN. Never discover or replace it at guard startup. The runtime role gets schema usage and function execution only. It must have no other table, owner or administrative privileges.

Supply this object as the ledger field of [Authorization](../../docs/INVOCATION_INTEGRITY.md). Keep the existing authenticated host, strict pins, signed approval lookup and isolated child. Configuration must be trusted, including libpq environment and file paths. Never print the DSN or pass it to graph state, logs, tool arguments or the server.

```python
from uuid import UUID
from mcpshield.proxy.postgres import PostgresLedger

ledger = PostgresLedger(
    "host=ledger.example.invalid dbname=shield user=mcpshield_guard "
    "sslmode=verify-full sslrootcert=/etc/shield/ca.pem passfile=/run/secrets/pgpass",
    UUID(configured_ledger_id),
)
```

The guard verifies the signature first. The database function locks the singleton clock row for the pinned UUID, reads wall time after acquiring the lock, rejects clock rollback and expired or premature approvals, then inserts the unique ID. A successful synchronous commit must return before dispatch. The guard checks host time and pins again. Only the ID and clock state persist in the ledger. An unavailable database, wrong UUID, timeout, invalid certificate or uncertain commit denies forwarding. Never retry automatically or fall back to SQLite.

## Recovery and capacity

Stop protected traffic before migrating. Drain existing grants through expiry with a clock margin and invalidate old signing authority before activating a new ledger. Never run both ledgers for an overlapping set of valid grants. Fence old writers and verify every acknowledged spend survived before resuming. A writable clone, stale replica or rollback can split history even with the correct UUID. If state is uncertain, invalidate outstanding approvals and rotate keys before recovery. Keep spent records and monitor growth. A compromised guard login can burn IDs and cause denial of service.

Each call opens a fresh TLS connection. The clock lock serializes spends. The configured connection, lock, statement and transaction timeouts are 3, 1, 3 and 5 seconds respectively. They do not guarantee an end-to-end deadline during network failure. The lab does not test multi-host failover, network partitions, long-running load, independent human approval or actual server effects.

## Timing

The [benchmark](../../tests/benchmark_distributed.py) prepares distinct synthetic grants and guards outside the timed section. Each worker count uses ten warmups and 100 independent protected calls. Per-call timing includes message handling, signature verification, TLS setup, database commit and memory-stream verification. Throughput uses elapsed batch time including scheduling. The p95 uses nearest rank. These are local protected-call timings with no remote issuer or paired control. Compare the raw samples in internal-run.json with your own run. Keep results and revision together and report suspected security issues [privately](../../SECURITY.md).
