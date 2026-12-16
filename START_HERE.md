# Start here: MCPShield experimental prerelease

The official Python distribution is [nullvora-mcpshield 1.1.1rc7](https://pypi.org/project/nullvora-mcpshield/1.1.1rc7/). Install in a clean virtual environment (Python 3.10+):

```bash
python -m pip install nullvora-mcpshield==1.1.1rc7
mcpshield --version
mcpshield scan --auto
```

Do not install the unrelated bare PyPI name mcpshield. No API key or MCP server execution is required for static scans.

- [Five-minute synthetic demo](docs/FIRST_SCAN.md) — even without an MCP client.
- [Run the offline authorization challenge](docs/AUTHORIZATION_CHALLENGE.md) and [report a result](https://github.com/Nullvora/MCPShield/issues/new?template=rc7_reproduction.yml).
- [Report your first scan](https://github.com/Nullvora/MCPShield/issues/new?template=product_feedback.yml) — tell us what worked and what did not.
- [Contribute a benchmark case](benchmarks/README.md) — help measure false positives and missed findings.
- [Contributing](CONTRIBUTING.md) and [known limitations](docs/LIMITATIONS.md).

Do not share raw configurations, secrets or private endpoints. Report vulnerabilities privately via [SECURITY.md](SECURITY.md). The stdio guard is defense in depth, not a sandbox.
