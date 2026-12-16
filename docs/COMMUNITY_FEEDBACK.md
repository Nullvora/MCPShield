# Community feedback register

Last reviewed: 2026-12-15. Source: [r/mcp launch discussion](https://www.reddit.com/r/mcp/comments/1ydreax/mcp_shield/), posted 2026-12-05. The register records feedback, implementation evidence, residual limitations and proposed next steps. It does not imply endorsement by commenters.

| ID | Recommendation | Status and evidence | Remaining work |
|---|---|---|---|
| CF-001 | Reinspect tool descriptions after the initial audit | Shipped: observed listings checked; expiry and invalidation in [PR 15](https://github.com/Nullvora/MCPShield/pull/15), rc2 onward | Client-driven inspection, no autonomous refresh; protocol-aware pagination and freshness in [issue 16](https://github.com/Nullvora/MCPShield/issues/16) |
| CF-002 | Reduce alert noise from harmless changes | Shipped: adaptive mode accepts only narrow ASCII title padding, restoring reviewed title; strict remains default | Broader normalization requires independent evidence; no automatic description approval |
| CF-003 | Prevent incremental drift from advancing trust | Shipped: compare against original reviewed pin; expiry never updates it | Metadata-invisible behavior changes remain outside this mechanism |
| CF-004 | Retain cumulative baseline-relative drift evidence | Partially shipped in [PR 19](https://github.com/Nullvora/MCPShield/pull/19): original/observed full hashes, field hashes, previous observation when retained, decisions and verified offline cross-session export; [design](DRIFT_INTELLIGENCE.md) | Hash deltas cannot reconstruct text; investigate opt-in locally protected human-readable review with explicit redaction and retention limits |
| CF-005 | Deliberate approval of changed definitions | Shipped: explicit new lock output and reviewed byte digests | Identity proof, signed provenance and approval access control remain open |
| CF-006 | Clarify free/open-source versus commercial offerings | Apache-2.0 license and README clarify existing local scanner, guard and reporting; future hosted/team offerings are separate | Keep website and release messaging consistent; no promise of future commercial terms |
| CF-007 | Enterprise interest in tool integrity and tamper-evident audit | LinkedIn feedback supplied by maintainer; [early adopter programme](EARLY_ADOPTERS.md) and [pilot discovery](PILOT_DISCOVERY.md) provide a controlled evaluation path | No external pilot confirmed; validate audit evidence, retention and approval needs with willing evaluators |
| CF-008 | Narrow adaptive acceptance; metadata does not establish behavior (whoigitall, FizlandDev) | Existing strict/adaptive design retained; [PR 32](https://github.com/Nullvora/MCPShield/pull/32) merged complete bounded listing requirements | Real-client validation and behavior verification remain open |
| CF-009 | Directional drift, declared safety transitions and new destination fields (Visible-Apartment-28) | [PR 33](https://github.com/Nullvora/MCPShield/pull/33) merged fixed-code directional triage; no trust expansion | Independent evaluation, nested schema semantics and provenance |
| CF-010 | [Quelum Wilson, issue 37](https://github.com/Nullvora/MCPShield/issues/37#issuecomment-7713487413) requested binding across transformed calls, stale definitions, replay races and outages | Draft embedded verifier and [synthetic challenge](AUTHORIZATION_CHALLENGE.md) | [Cedar and OpenSSL](../examples/cedar/README.md) tested internally. Independent reproduction, production issuer and real-client validation remain pending. No assessment commissioned. |

| CF-011 | Maintainer-supplied feedback: direct resource API bypass and credential ownership (Harvey-Lane-251) | Proposed: [authenticated resource lab and network boundary](DELEGATED_AUTHORIZATION.md); not shipped | Independently verify resource enforcement, real provider integration and supported host isolation. Original comment permalink not independently verified. |
| CF-012 | Maintainer-supplied feedback: agent A delegates a USD 500 action to B, then A is revoked (usually_guilty99) | Proposed: [signed chains, serialized ancestor revocation and budgets](DELEGATED_AUTHORIZATION.md); not shipped | Independent reproduction, authority lifecycle and resource-side commit boundary. Original comment permalink not independently verified. |

## Evidence and limitations

Earlier beta: [1.1.1rc5](https://github.com/Nullvora/MCPShield/releases/tag/v1.1.1rc5), [PyPI](https://pypi.org/project/nullvora-mcpshield/1.1.1rc5/). Internal benchmark suites: [static](../benchmarks/README.md), [metadata/runtime](../benchmarks/METADATA_RUNTIME.md). Their synthetic cases are maintainer-authored, not independent production effectiveness evidence. Do not confuse metadata integrity with behavior attestation or audit-chain integrity with immutable retention.

## Follow-up routine

Review the source discussion for new technical feedback, avoid duplicate replies, link accepted recommendations to a GitHub issue or PR, and return to the original comment with verified release evidence. Mark partial implementations explicitly. Invite sanitized reproductions via the [community challenge](https://github.com/Nullvora/MCPShield/issues/29). Do not copy private configurations or secrets into public issues. Report security vulnerabilities via [SECURITY.md](../SECURITY.md). No automatic posting, unsolicited outreach or vote manipulation.
