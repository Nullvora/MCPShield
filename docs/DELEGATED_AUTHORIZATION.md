# Delegated authorization (experimental, embedded host)

Status: experimental rc7 source prerelease candidate; consult the [release page](https://github.com/Nullvora/MCPShield/releases/tag/v1.1.1rc7) for publication and artifacts. Not production-stable. See [issue #37](https://github.com/Nullvora/MCPShield/issues/37). The aim is to test a narrowly defined security boundary, not to claim that a proxy can control every action an agent may take.

## Security contract

A trusted host supplies authenticated original principal, originating actor/session (root), executing actor/session (leaf), audience, protected tool mapping and an issuer public key. Neither agent arguments, request metadata, nor tool output can supply those values or select the chain. The host's trusted lookup returns centrally Ed25519-signed certificates. A root authorizes delegation, each next certificate binds its complete signed parent, and only a terminal certificate authorizes an invocation. The issuer must authenticate and authorize every delegation request; this module does not implement that approval service or identity lifecycle.

A chain contains 2–8 certificates and no repeated grant ID or actor. It binds the original principal and the trusted originating actor/session, server, audience, exact approved tool definition and all fixed arguments (including the destination and currency). Each parent can only permit a narrower or equal budget and validity window. Only the configured positive integer amount and opaque operation ID may vary across leaves. The terminal grant binds the actual actor, session, complete canonical arguments and exact amount. Its signature and every ancestor signature are verified. The certificate format uses the existing Python JSON/digest convention; it is not a general cross-language canonicalization standard. Max certificate life: 300 seconds; max amount: 2^53-1 minor units; no conversion or floating-point values.

The ledger serializes consumption and revocation in one transaction. A successful transaction consumes the terminal ID once and charges **every ancestor** by that amount. Shared budget cannot be exceeded by sibling grants even under concurrent workers. Revoking any grant ID blocks subsequent consumption through it, including descendants never seen before. IDs must be unique per issuer trust domain; never reissue IDs. The grant ID is not the resource operation ID.

The authorization linearization point is the durable ledger commit. An acknowledged revocation before that point denies the invocation; an already committed authorization may proceed. Revocation is not rollback of a completed effect or cancellation of an in-flight request. On ambiguous commit the guard denies dispatch and does not retry or refund; a grant may be burned. Pin or expiry changes after consumption can also burn a grant without dispatch. A resource must independently implement idempotency and, when policy requires revocation up to the instant of effect, a transactional resource-side check. No distributed exactly-once claim is made.

## Trusted host configuration

Install the authorization extra and use the embedded guard, not a user-controlled CLI or message field. Example:

```python
from pathlib import Path
from uuid import UUID
from mcpshield.proxy.delegation import (
    AmountScope, DelegatedAuthorization, SQLiteDelegationLedger,
    provision_delegation_ledger,
)

# Provision once as the trusted operator; securely persist the UUID.
# ledger_id = provision_delegation_ledger(Path("/private/delegation.sqlite"))
ledger = SQLiteDelegationLedger(Path("/private/delegation.sqlite"), UUID(pinned_ledger_id))
authorization = DelegatedAuthorization(
    principal=verified_principal, origin_actor=verified_origin_actor,
    origin_session=verified_origin_session, actor=verified_actor, session=verified_session,
    audience="payments", scopes={"send_report": AmountScope("to", "amount_cents", "operation_id")},
    public_key=pinned_issuer_public_key, ledger=ledger, lookup=trusted_issuer_lookup,
)
# Pass authorization=authorization to StdioGuard with strict reviewed pins.
# Only an independently authorized operator should invoke ledger.revoke(grant_id).
```

Names in the example are values supplied by the integrating trusted host; there are no embedded credentials. For synthetic certificate issuance and the actual guard wiring, see [test_delegation.py](../tests/test_delegation.py). Do not use its fixture as an approval service. All security-sensitive tools must be configured and their definitions reviewed; an unlisted tool is subject to normal policy, not this delegation check. Use separate isolated trust domains for different issuers; protect ledger directories, clock, host process and public key configuration from the agent.

For multiple workers, install the postgres extra. Provision [the dedicated schema](../examples/delegation/provision.sql) once in a trusted database as a dedicated non-login owner with the restricted runtime role `mcpshield_guard` created separately. Store the returned UUID through the trusted configuration path. Supply the existing TLS verify-full PostgresLedger configuration with that UUID to PostgresDelegationLedger. Do not configure a fallback ledger or mix v1 and delegated grants to authorize the same effects. All workers must share the one authoritative ledger. The runtime database role can consume but cannot read/reset/revoke ledger state; the operator revokes through the owner-controlled function in a durable transaction. Database authentication/TLS does not authenticate the original agent; the trusted host does. The DB trusts the verifier to submit verified certificates. Restoring old data under an unchanged UUID may resurrect consumed authority: never restore or fail over without a trusted recovery procedure that invalidates outstanding grants, rotates ledger identity and reestablishes budgets. No malicious-admin or rollback resistance is claimed. Use a trusted clock; successful transactions reject regression relative to recorded time, not every possible wall-clock change.

## Resource isolation and reproducible evaluation

If a model or untrusted process can access a resource directly with usable credentials, a proxy decision is not complete mediation. Keep credentials in the trusted executor, use resource-side authorization, and apply OS/network restrictions outside the guard. The loopback synthetic payment resource requires an independently generated bearer credential; an unauthenticated or wrong-credential request is rejected. Forwarded authorized bytes are passed to the resource by the trusted executor. A durable operation ID provides resource-side idempotency and conflicting arguments are rejected. This is a lab model, not a production payment adapter, credential broker, real provider or comprehensive sandbox.

From the rc7 tagged source once published, or from the exact candidate revision, with Python 3.12:

```sh
python -m pip install -e ".[dev,postgres]"
python -m pytest -q tests/test_delegation.py tests/test_delegation_resource.py
# PostgreSQL 17 with TLS support, openssl, ordinary non-root user:
MCPSHIELD_PG_BIN=/usr/lib/postgresql/17/bin python -m pytest -q tests/test_delegation_postgres.py
# Linux with unprivileged namespaces, bubblewrap, ordinary user:
python -m venv --without-pip /tmp/mcpshield-netprobe
/tmp/mcpshield-netprobe/bin/python examples/identity/check_network.py
```

The PostgreSQL suite automatically manages a disposable TLS cluster; do not use a production database. The network probe uses a temporary host listener and synthetic environment/file canaries, not real secrets. Validate a positive host control and an isolated child without reachability or credentials. Neither lab establishes that arbitrary third-party MCP clients, servers or downstream providers are isolated.

Test expectations: valid grants forward once; unknown, revoked, expired, replayed, transformed, over-budget, spliced, cross-origin, cross-session, cross-principal and stale-definition requests fail closed; concurrent workers cannot overspend or reuse a leaf; an unavailable issuer/ledger or ambiguous commit cannot dispatch. The resource test verifies actual synthetic effects, including a new grant for an already executed operation. Record platform, commit, test results and sanitized counterexamples, not credentials. Independent reproduction and production issuer/resource integration remain open.


The [live framework reproduction](DELEGATION_TESTER_HANDOFF.md) additionally exercises LangGraph with real stdio guard and trusted executor processes, an authenticated synthetic HTTP resource, persistent operation IDs, and HMAC audit verification. It does not sandbox arbitrary graph code: the deterministic graph and operator callback are trusted fixture code, and the trusted executor holds the lab credential. The separate network-isolation probe tests a restricted child without that credential. No real money, credentials, production approvals or provider accounts are used.
