# PyPI distribution and release gates

The bare PyPI distribution mcpshield belongs to another project. The qualified distribution nullvora-mcpshield has a verified [rc7 public baseline](DISTRIBUTION.md). Each new version must be published and independently checked. CLI command and imports remain mcpshield. Published rc3 artifacts are unchanged.

For a new publishing setup, follow the initial registration steps below. The existing Nullvora project already has a trusted publisher. Do not merge the version candidate or enable publishing before verifying the intended PyPI namespace is available to the owner and that the publishing configuration is correct. PyPI pending publishers do not reserve a name. If the name is occupied by another publisher, choose a different owned name.

1. Sign in to PyPI and add a pending trusted publisher at https://pypi.org/manage/account/publishing/ with project nullvora-mcpshield, owner Nullvora, repository MCPShield, workflow release.yml, environment pypi.
2. In GitHub, create environment pypi and restrict deployments to the main branch; configure required approval if available. Review the workflow. Keep MCPSHIELD_ENABLE_PUBLISH unset until the owner has verified the pending publisher and authorized the release.
3. Merge only after the full candidate CI matrix passes. The source prerelease workflow publishes the versioned candidate to GitHub with versioned wheel/sdist and checksums after CI and an isolated installation smoke test.
4. Verify the official release and exact artifacts. Set MCPSHIELD_ENABLE_PUBLISH=true only after authorizing the protected environment. Manually dispatch release.yml on main. It checks release/tag, checksums, distribution metadata and clean installation, then publishes the same artifacts using OIDC, with no static token.
5. Verify the PyPI project metadata, release filenames, digests, installation, and CLI identity before advertising. Do not publish under the unrelated bare name or use --skip-existing. Disable the gate after this one-version release.

This does not publish anything to PyPI on merge. Existing GHCR releases and the rc3 Docker archive remain separate.
