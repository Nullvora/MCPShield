# Invocation authorization · candidate review notes

Historical review notes for [PR 43](https://github.com/Nullvora/MCPShield/pull/43), related to [issue 37](https://github.com/Nullvora/MCPShield/issues/37). The integrated changes are included in rc7 candidate [PR 47](https://github.com/Nullvora/MCPShield/pull/47); verify the release tag and artifacts before using the version.

## What changes

- The embedded Python guard can require externally signed Ed25519 grants for mapped tools. It binds the inspected definition, full arguments, destination, authenticated principal, session, audience, server, tool, time window and grant ID. Existing denials precede grant lookup.
- A persistent local SQLite ledger enforces single use. A failed attempt after consumption can burn a grant. Reconcile uncertain delivery before requesting another approval.
- The reference Cedar service and Keycloak lab demonstrate approval retrieval over mutual TLS and session checks. The host remains responsible for authentication and approval custody.
- The server pipe now completes short writes using only the unwritten suffix. On an I/O error the guard closes that stream so a later frame cannot follow a partial frame.
- The [offline check](AUTHORIZATION_CHALLENGE.md) exercises the guard without a live identity provider. The [SDK lab](../examples/identity/README.md) records synthetic server events and full round-trip times.

## Operator impact

Existing installations do not enable grants automatically. Grant mode requires strict required pins, enforce mode, no argument capture and an explicit environment for the child. Use absolute paths. Mapped calls reject extra metadata. The CLI alone does not enable grants. Keep the issuer key private, provision the ledger once and protect it from the child. Preserve spent state across restarts and key replacement. If rollback is necessary, stop protected traffic first. Never silently switch to an unprotected guard.

## Review and release gates

1. Verify the exact revision, integrity manifest, wheel installation and all platform checks. Confirm short writes finish once and interrupted writes close the pipe.
2. Reproduce the redirect, wrong-session, replay and concurrency results. Record an independent review separately from maintainer runs. Report security issues through [private disclosure](../SECURITY.md).
3. Review identity trust, key custody, clock and storage integrity, sandbox boundaries and compatibility with the target client. Production network isolation and multi-host replay protection remain open.
4. Obtain maintainer approval before merging, assigning a release version or publishing. A preview deployment does not change production.

The observed boundary ends at dispatch. A successful authorization cannot attest human intent, delivery, actual server effects or downstream retries.
