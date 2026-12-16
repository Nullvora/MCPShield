# Experimental data-domain enforcement

This research branch tests a simple question. An agent can read HR data and publish marketing reports. Can a new agent or a restarted guard publish a summary after the first agent reads HR data? The trusted host tracks possible exposure even when a report is paraphrased or a tool fails. This work is separate from the rc7 release.

## Reproduce the boundary

Use an isolated source checkout of this branch with Python 3.12. All fixtures use synthetic inputs. The exchange tests use loopback HTTPS and short-lived lab keys. No cloud account, model or real data is needed.

```sh
git rev-parse HEAD
python -m pip install -e ".[dev,workload]"
python -m pytest -q tests/test_data_governance.py tests/test_runstate.py tests/test_workload.py tests/test_containment_lab.py
python tests/governance_stdio_demo.py
python tests/containment_lab.py
```

| Experiment | Expected observation | Evidence boundary |
| --- | --- | --- |
| Two live stdio children | One marketing-only public write, one internal write, no combined public write, verified audit chain and zero raw HR canary matches | Temporary destination journal and selected canary only |
| Restart and containment | After the HR child exits, a fresh public sink is denied. A second fresh sink stays quarantined until an operator resumes the run. Only one internal write reaches the journal. | Separate child processes on one host |
| Concurrency and revocation | Two processes preserve both exposures. A revoked run cannot resume. A grant lookup racing revocation cannot dispatch. | Local SQLite serialization |
| Workload exchange | Real loopback HTTPS, verified client certificate, signed exchanged token, one guarded dispatch and denied replay | Synthetic issuer, in-memory dispatch target |
| Draft withdrawal | A revoked run permits separately approved withdrawal of one unsent draft. A retry returns the previous outcome. Sent work requires human review. | Disposable test database only |

For a reproduction report, record the commit, operating system, Python version, test totals, first failing test and observed effect counts. Share only sanitized results. Exclude tokens, arguments, identities, ledgers and private keys. Independent reproduction remains open. Report security-sensitive findings through [SECURITY.md](../SECURITY.md).

## Policy and grant configuration

The trusted host supplies a version-1 contract and an independently reviewed lock. Each exact server and tool name maps to a full definition digest computed with `argument_digest`. The `reads` list identifies domains a response may expose. The `accepts` list limits which earlier exposures may reach this tool. A forbidden combination restricts an otherwise allowed set. Domains come from the host. A model cannot relabel data.

```json
{
  "version": 1,
  "domains": ["hr", "marketing", "directory"],
  "tools": [{
    "server": "public",
    "tool": "write_report",
    "definition_sha256": "sha256:REPLACE_WITH_FULL_REVIEWED_DEFINITION_DIGEST",
    "reads": [],
    "accepts": ["marketing", "directory"],
    "forbidden_combinations": [["marketing", "directory"]],
    "requires_grant": true
  }]
}
```

Use `requires_grant` for tools requiring exact invocation approval. It defaults to false. Setting it to true requires a matching authorization destination at guard setup and dispatch. Existing configured grant requirements still apply. Use fixed endpoints or bind every variable destination and argument through trusted invocation policy. The host must establish how a tool interprets its arguments.

Each guard requires enforced strict pins, disabled sampling and disabled argument capture. Unknown tool calls, changed definitions, unauthorized combinations and untrusted call metadata fail closed. Before consumption, a denial preserves the grant. A race detected after consumption can burn it. The final check reserves potential exposure before dispatch. A failed call keeps its exposure. Each tool must accept all previously exposed domains, which may block some legitimate work. Revocation cannot recall a call already dispatched. The resource needs its own authorization and idempotency checks.

## Signed run lifecycle

1. Select a trusted principal, root session, originating agent and fresh random 128-bit ledger ID. Create a `RunBinding` with the complete contract digest, issue and expiry times, optional workload profile and optional `quarantine_on_violation=True`. Sign `binding.signing_bytes()` with a separately controlled Ed25519 issuer.
2. Pin the issuer public key. Construct `RunLedger` with the verified binding, signature, a unique private absolute path and a random 32-byte MAC key protected outside the database. Provision once under trusted administration. Never create a replacement file or switch to transient mode for a continuing run.
3. Give each participating guard a `DataGovernance` with the same principal, root session and authenticated ledger. Bind delegated certificates using `request_for(..., run_digest=binding.digest)` and the identical digest in `DelegatedAuthorization`. See [the executable fixture](../tests/test_runstate.py). Without a ledger, share one in-memory instance across guards and retire the run on exit.
4. SQLite serializes reservations on one host. The authenticated row retains exposure, status, revision and last committed time. Unavailable, malformed, expired and locked state prevents dispatch. Time before the last committed timestamp is denied. With automatic quarantine enabled, a domain or composition violation also persists a hold in that transaction. Other denials do not trigger an automatic hold.
5. A trusted operator reads `snapshot()` and calls `control("quarantined" | "active" | "revoked", expected_revision=...)` with one chosen status. Only a quarantined run can resume. Stale changes fail. Revocation is terminal. Keep this API and all provisioning capability away from agents. The lab assumes an authenticated operator and does not provide an administration service.

HMAC detects altered rows. It cannot detect restoration of an entire earlier valid file without an independent checkpoint. Protect the directory, clock, issuer configuration and key material. Do not use network filesystems or rely on this ledger across hosts. Exposure and grant consumption are separate transactions.

## Workload identity and telemetry

Use a dedicated trust bundle and client certificate on the host's verified TLS contexts. The operator selects a fixed HTTPS exchange endpoint. `exchange_access_token` sends a constrained token-exchange request, rejects redirects, extra scope, refresh tokens and malformed or oversized responses. Do not pass credentials over MCP. A returned token must still pass resource verification.

The signed run can pin `workload_profile(issuer, public_key, audience)`. When present, the guard requires a verified `WorkloadSession` on a fresh server-side mutual TLS connection and a delegated grant for every tool. The host must associate the incoming request with that exact connection. The verifier checks the sole URI SAN against the expected SPIFFE-style actor, certificate thumbprint, Ed25519 issuer key, issuer, audience, principal, current actor, session, run, exact scope and lifetime of at most 300 seconds. Nested actor history supplies no authority. See [the TLS fixture](../tests/test_workload.py). Live SPIRE issuance, trust rotation, provider interoperability and certificate revocation remain unverified.

Audit events and spans expose contract digest and flags for durability and workload checks. Tool names and metadata may still be sensitive. A canary check cannot prove absence of every leak. Never export raw production traces from the lab.

## Containment limits

[The recovery exercise](../tests/containment_lab.py) authenticates an operator decision bound to a revoked run, resource identifier and revision. Signed evidence and the draft change commit together. No production rollback is implemented. Irreversible effects need human handling.

Coverage is limited to guarded tools/call. Other protocol methods, direct APIs, child file and network access and host compromise require independent isolation. Domain labels model possible access without inspecting semantic lineage. No risk score overrides a denial. Broader work includes external checkpoints, distributed enforcement, measured false positives, live identity integration and independent review.
