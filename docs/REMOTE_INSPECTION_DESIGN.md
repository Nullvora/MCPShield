# Complete inventory and remote freshness design

This candidate strengthens the existing point-in-time live inspection client (stdio, Streamable HTTP and legacy SSE): listing results must be well-formed, complete within the default 50 pages (configurable in the internal API up to 128) and 4096 items, use distinct bounded nonempty cursors, and contain unique nonempty tool names. Incomplete results raise rather than returning an approved-looking prefix. CLI pin/verify reject errored, empty or ambiguous inventory sets. These changes do not bound the underlying HTTP response body or establish a transport-wide deadline. Remote runtime calls are not mediated.

Directional evidence now also distinguishes changed annotation values at recognized nested schema positions, including descriptions, examples, defaults and output descriptions. It reports fixed codes and counts rather than raw values. Generic structural signals remain; annotation changes are not proof of changed semantics. A bounded traversal may explicitly report incomplete comparison. No approval decision changes.

## Remote refresh design (not implemented)

Use the final [2026-07-28 specification announcement](https://blog.modelcontextprotocol.io/posts/2026-07-28/) and [SDK cache guidance](https://py.sdk.modelcontextprotocol.io/client/caching/). Modern stateless results advertise ttlMs/cacheScope and clients can opt into subscriptions/listen. Legacy clients use initialize and session state. Neither server hints nor notifications establish trust.

- Isolate each inventory by exact configured endpoint, protocol, authenticated authorization context and local reviewed baseline digest. Never share private results, and conservatively avoid sharing even public results initially. Do not persist bearer tokens in cache keys or evidence.
- Revalidate a complete inventory against the original baseline. Local freshness deadline is at most the configured maximum and valid server hint; zero or absent/invalid hint means no reusable modern cache. Legacy requires explicit local policy. Invalidate on notification, context rotation, session reset, changed baseline, expiry or refresh failure.
- Use one in-flight generation per context; reject late replies, malformed pages and incomplete refreshes. Bound cache state, network requests, bytes, time and notification reconnects. Notifications are advisory; check freshness even if none arrives.
- Before any future remote enforcement integration, validate real modern and legacy clients, principal isolation, missed notifications, stale replies and failure recovery. Do not auto-repin. Point-in-time pin/verify is not remote runtime enforcement or behavior attestation.

The local mock tests in this change exercise listing and text triage only; cache, subscriptions and network lifecycle integration remain separate milestones.
