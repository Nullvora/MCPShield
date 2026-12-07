# Verified distribution — MCPShield 1.1.1rc3

The official GitHub prerelease is https://github.com/Nullvora/MCPShield/releases/tag/v1.1.1rc3, targeting commit 0274c3edf4a5e89265ce79bc11ff87a5a0e5bf83. Its wheel and source archive have a SHA256SUMS manifest. Install from that release in a clean virtual environment. The bare PyPI name mcpshield is a different project.

## Container distribution

The Container archive workflow builds from the exact released commit, verifies a local offline scan, saves the Linux amd64 image to a compressed Docker archive, reloads it, checks the version and publishes the archive with a separate SHA256SUMS file. Check that both assets exist in the release before use. This is a downloadable image archive, not a registry publication, and no floating latest tag is supplied.

Download the two container assets into the same directory and run on Linux amd64:

```bash
sha256sum -c container-linux-amd64.SHA256SUMS
gzip -dc mcpshield-1.1.1rc3-linux-amd64.tar.gz | docker load
docker run --rm --network none mcpshield:1.1.1rc3 --version
```

For static scans of your configuration use a read-only bind mount, and review the output locally. Do not assume process containment from MCPShield's runtime guard.

## GHCR authorization

The rc2 workflow reached Docker push after successful authentication, local build and smoke test. GHCR rejected the push with 'denied'; the exact account-side cause is not established. An organization/package administrator must inspect package creation policy and the existing package (if any), and grant MCPShield repository Actions write access under Manage Actions access. Keep job-level packages: write. Do not relax organization-wide privileges or use a personal token in source. Verify anonymous pull before claiming public availability.

## PyPI

Do not publish the unrelated bare name. Verify an organization-qualified name and register a PyPI pending trusted publisher, specifying the exact organization/repository/workflow/environment. Use a new package version, review wheel metadata, and perform isolated installation and registry verification. Ownership of a candidate name is not implied by its absence from search. Do not enable publishing until ownership and authentication are confirmed.

## Community

The rc3 release is verified. Drift evidence consists of baseline-relative hashes and structural field hash deltas, not reconstructable plaintext. No autonomous polling or underlying behavior attestation is claimed.
