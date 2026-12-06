# Release runbook — 1.1.1rc2

This is a source beta, not production containment. Merge only after review and the full PR matrix passes. The dedicated Source prerelease workflow runs on the main-branch version change (or manual dispatch on main), validates the exact commit, tests the built wheel in an isolated environment, and publishes a GitHub prerelease with wheel, sdist and SHA256SUMS. Existing tags/releases are never overwritten.

The one-time workflow is scoped to 1.1.1rc2; update its explicit candidate guard and tag for a future release. Verify the release and tag target against the validated commit before announcing. If workflow writes are denied, an administrator may manually create a prerelease from the validated commit using its matching artifacts. Never bypass the smoke or CI gate.

PyPI: use the existing gated tag workflow only after configuring the protected pypi environment, verifying package ownership, registering the GitHub trusted publisher for release.yml, and explicitly setting MCPSHIELD_ENABLE_PUBLISH. The GitHub-token-created tag does not automatically trigger a second workflow; configure a separate approved publishing trigger before attempting to publish. Do not claim PyPI availability until verified.

GHCR: build from the validated commit, smoke-test the image, configure package permissions and visibility, then publish an immutable version tag and record the image digest. Do not publish a floating latest tag for a prerelease. The current release does not publish a registry image.

After release, test the published wheel and collect reproducible reports through the GitHub feedback form. Do not announce unimplemented adaptive description approval, behavioral attestation or HTTP runtime enforcement.
