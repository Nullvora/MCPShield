# Your first MCPShield scan

This five-minute exercise uses a deliberately insecure synthetic MCP configuration. It does not execute the configured commands or connect to the example URLs. Use static scanning only; do not add --live or launch the fixture. Python 3.10+ is required.

## 1. Install in a clean environment

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install nullvora-mcpshield==1.1.1rc5
mcpshield --version
```

The version should be 1.1.1rc5. Do not install the unrelated bare PyPI distribution mcpshield.

## 2. Save the demo fixture

Save the following as demo-mcp.json (all paths and hosts are illustrative):

```json
{
  "mcpServers": {
    "remote-tools": {
      "url": "http://mcp.example.com/sse"
    },
    "docker-tools": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "--privileged", "-v", "/var/run/docker.sock:/var/run/docker.sock", "example/mcp"]
    },
    "filesystem": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/"]
    }
  }
}
```

## 3. Scan and inspect the findings

```bash
mcpshield scan demo-mcp.json --fail-on none --html demo-report.html
```

Review findings for plaintext transport, Docker privilege/socket access and broad filesystem scope. The output includes risk/severity and remediation advice. The exact score may change with rules; this is a demonstration, not an independent benchmark. Open demo-report.html locally. Exit code 0 here means the scan completed without a configured finding threshold; it does not mean the configuration is safe. Exit code 2 means incomplete scan or usage error.

## 4. Scan your own configuration

```bash
mcpshield scan --auto
```

Review results locally; do not publish configuration files or reports containing sensitive information. Static scanning is not server behavior attestation. Do not use live audit or the runtime guard on untrusted servers without OS isolation and network restrictions.

## 5. Give feedback

Open https://github.com/Nullvora/MCPShield/issues with your version, operating system, redacted reproduction, expected and actual behavior. Never upload real credentials, private endpoints or unredacted logs. See [limitations](LIMITATIONS.md) and [feedback](FEEDBACK.md).
