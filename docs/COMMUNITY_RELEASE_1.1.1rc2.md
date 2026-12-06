# Community release: MCPShield 1.1.1rc2

Official release: https://github.com/Nullvora/MCPShield/releases/tag/v1.1.1rc2

The r/mcp discussion asked whether changed tool metadata is rechecked and whether strict pinning creates too much noise. The released implementation inspects each observed tool listing; list-changed notifications invalidate the cache. The new opt-in freshness policy blocks expired approvals until a fresh listing is inspected. Strict pinning is still the default. Experimental adaptive mode only normalizes simple ASCII title padding back to its reviewed value. It does not approve changed descriptions, schemas, annotations or unknown metadata. It cannot attest unchanged server behavior.

Validation: 15-job release CI, isolated wheel installation, static scan smoke test, and SHA256SUMS published alongside the artifacts. No independent detection-accuracy claim is made.

MCPShield is Apache-2.0 licensed. The local toolkit requires no account or subscription for static scanning; planned hosted services are separate. **Do not install the unrelated PyPI distribution named mcpshield.** Download the official release wheel instead.

Please report reproducible feedback using the repository's issue templates and remove credentials from logs. For vulnerabilities, follow SECURITY.md.
