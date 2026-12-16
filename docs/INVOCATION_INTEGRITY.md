# Invocation integrity: initial static constraints (candidate)

An opt-in runtime policy can restrict exact tool names to a list of SHA-256 digests of complete, operator-reviewed JSON argument objects. This is a static allowlist, not a user-intent detector, a one-time authorization grant, or proof of server behavior. Use a reviewed lock and existing deny rules as additional controls.

Generate the digest locally from an already reviewed JSON object using the installed library:

    python -c "import json,sys; from mcpshield.proxy.policy import argument_digest; print(argument_digest(json.load(sys.stdin)))" < reviewed-arguments.json

Example policy structure (replace the placeholder with the actual digest):

    mode: enforce
    tools:
      require_pinned: true
    arguments:
      exact_per_tool_sha256:
        send_report: ["sha256:REPLACE_WITH_64_LOWERCASE_HEX_CHARACTERS"]

Exact tool name matching only; absent tools retain existing policy behavior, an empty digest list denies every invocation of that tool, and multiple digests allow any exact reviewed object. Key order does not matter; JSON types and array order do. Missing fields, extra fields, or altered destinations do not match. The digest is of parsed arguments, not the full JSON-RPC message; metadata and other protocol fields are not covered. This mechanism is specific to MCPShield's Python JSON encoding and is not a cross-language canonicalization standard. Existing denial and pinning checks still apply. Monitor mode flags without blocking. The constraints are reusable, not single-use and not time-limited.

Do not store sensitive raw arguments in shared policy files; even digests can permit guessing low-entropy values. Existing logs and optional capture settings may still disclose information. Restrict access to reviewed files and policy. No network calls or runtime sandboxing are added. The server can ignore its arguments, and an authorized tool can still cause unintended effects; do not treat a matching digest as proof of legitimate execution.

## Detached invocation grants (draft Python integration)

[Issue 37](https://github.com/Nullvora/MCPShield/issues/37) extends the static constraint from PR 41. A trusted application embeds StdioGuard with the authorization extra. The CLI and YAML alone cannot enable this feature. Do not fall back to the ordinary proxy if configuration fails.

For SQLite, provision the ledger once, outside the server account, on a persistent local filesystem with working SQLite locks and sync. Use a private directory and deny the child access to it and its journal files. Do not recreate it on restart.

```python
from pathlib import Path
from mcpshield.proxy.authorization import provision_ledger

provision_ledger(Path("/var/lib/shield/spent.sqlite"))
```

The following integration assumes the host has authenticated one principal and established a fresh session. Supply a preconfigured audience, server mapping, verified lock and issuer public key. Keep the private key in a separate authority. The adapter must use an authenticated channel with a bounded timeout, retrieve a previously approved grant or return None, and raise on service errors. Do not sign requests just because they arrive.

```python
from pathlib import Path
from mcpshield.proxy.authorization import Authorization
from mcpshield.proxy.guard import StdioGuard
from mcpshield.proxy.policy import Policy

def reports_guard(principal, session, issuer_key, lookup, reviewed_lock):
    auth = Authorization(
        principal=principal, session=session, audience="reports",
        destinations={"send_report": "to"}, public_key=issuer_key,
        ledger=Path("/var/lib/shield/spent.sqlite"), lookup=lookup,
    )
    policy = Policy(require_pinned=True, max_pin_age_seconds=60,
                    allow_tools=["read_note", "send_report"])
    return StdioGuard("/opt/isolated/reports-wrapper", [], policy,
                      lock=reviewed_lock, server_name="reports-prod", authorization=auth)
```

Use a dedicated guard per authenticated session. Run the child through an independently isolated launcher with a scrubbed environment. The example wrapper is site-specific. Preserve deployment deny rules and rate limits. Enumerate every high-impact tool and alias, and deny unneeded tools. Unmapped tools keep ordinary policy checks.

### Issuer contract

1. The authority constructs a Binding from independently reviewed inputs. Exact strings identify principal, session, audience, server and tool. Use argument_digest on the complete reviewed definition, complete arguments and the single-field object containing the configured destination key and value. Keys and string values are case-sensitive. No URL resolution, Unicode normalization or destination inference occurs.
2. Use Python sorted compact JSON, UTF-8, ensure_ascii=False and allow_nan=False for each digest. Compare the full definition including extensions. The static pin hash alone omits some fields. Use the supplied Python functions for interoperability. Avoid high-precision numeric values that cannot survive Python JSON parsing.
3. Generate a fresh 128-bit random ID as 32 lowercase hex characters. Use integer Unix seconds with issued_at <= now < expires_at and lifetime 1 to 300 seconds. Sign exactly signing_bytes(binding, grant_id, issued_at, expires_at) with Ed25519. This includes the versioned domain prefix. Return Grant(grant_id, issued_at, expires_at, signature) with the raw 64-byte signature via the trusted adapter. The runtime pins one raw 32-byte public key and reconstructs the message locally.
4. On revocation, withdraw outstanding grants at lookup, replace compromised keys out of band and restart affected guards. Retain the same ledger across rotation. There is no built-in revocation feed or key discovery.

### Consumption and failure

For shared state across guards, pass a [PostgresLedger](../examples/distributed/README.md) in place of the path. The database checks time and commits the spent ID before dispatch. A failed lookup or storage error denies the call. Never mix backends for overlapping grants.

With SQLite, each verification opens the existing ledger read/write. BEGIN IMMEDIATE serializes writers before checking the clock and inserting a unique ID. A FULL synchronous commit precedes forwarding. Missing, corrupt or busy storage, missing approvals, exceptions, bad signatures and context mismatches withhold the call. The guard checks pin generation, configured freshness and time again after the consumption audit event. An invalidation or failed send may burn the grant. Reconcile ambiguous effects before authorizing a new action. Never retry automatically.

See the [challenge](AUTHORIZATION_CHALLENGE.md) for evidence and the [threat model](THREAT_MODEL.md#invocation-grants) for assumptions.

## Tested provider adapter

The [Cedar integration](../examples/cedar/README.md) supplies a loopback TLSGrantLookup and a separate reference decision process. An offline OpenSSL fixture supplies the signed record. The provider cannot mint approvals. Identity authentication, service isolation and production key management remain host responsibilities.
