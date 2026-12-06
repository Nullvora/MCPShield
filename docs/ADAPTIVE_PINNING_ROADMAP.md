# Tool-definition drift: engineering roadmap

Community feedback from r/mcp identified a practical tradeoff: exact hashes are defensible but benign edits can cause unnecessary review. A tool's description is model-visible attack surface, so semantic equivalence cannot be assumed from a string edit.

This change retains strict pinning by default. The experimental adaptive runtime mode is intentionally narrow: only simple ASCII trailing title padding is normalized to the exact approved title; all other changes require review. Freshness is opt-in and client-driven. See [runtime guard](RUNTIME_GUARD.md).

Next milestones:
- Evaluate broader change classifications with an independently reviewed corpus of benign edits and adversarial metadata; report false positives and false negatives, not only test counts.
- Design a protocol-aware refresh mechanism with pagination, concurrent requests, timeouts and bounded state; test against modern and legacy MCP clients.
- Add explicit offline review/approval UX, with a signed baseline and provenance verification rather than automatic repinning.
- Investigate process identity, package digests and out-of-band behavioral attestation. Identical metadata does not establish identical execution.
- Measure repeated-list overhead and audit volume. No production performance or behavioral-drift detection claim is made.

## Reproduce
Run `pytest tests/test_adaptive_pinning.py tests/test_runtime.py` after installing development dependencies. Strict and adaptive policies, changed definitions, expiry, cache invalidation and audit deduplication are covered by regression cases. The full CI matrix is required before release.
