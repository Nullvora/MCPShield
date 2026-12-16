# MCPShield 1.1.1rc7 distribution

Use [nullvora-mcpshield on PyPI](https://pypi.org/project/nullvora-mcpshield/1.1.1rc7/#files) or the [GitHub prerelease](https://github.com/Nullvora/MCPShield/releases/tag/v1.1.1rc7) at `e2b18a2729db528bf8a359750209ce457d688269`. The bare PyPI project `mcpshield` belongs to another publisher.

```sh
python -m pip install nullvora-mcpshield==1.1.1rc7
mcpshield --version
```

| File | SHA-256 on PyPI and GitHub |
| --- | --- |
| `nullvora_mcpshield-1.1.1rc7-py3-none-any.whl` | `4d67f14f64fbf21fa2f0458f3a783de58dc9c5fbd3708f600a4de48e0eae7656` |
| `nullvora_mcpshield-1.1.1rc7.tar.gz` | `c3a7a5d01e26333b0daa3a2f409cc8d05d669c3780805c069f98bdc1d0f80d25` |

The [publishing run](https://github.com/Nullvora/MCPShield/actions/runs/49887470362) verified the release artifacts. See the [offline challenge](AUTHORIZATION_CHALLENGE.md) to test the installed wheel.

## Historical rc3 container distribution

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
