# MCPShield first-scan video recording plan

Target length: 75–90 seconds. Use real terminal output from a clean Python environment. No live server execution.

| Time | Visual | Narration |
|---|---|---|
| 0–10 s | Nullvora title and MCPShield repository | AI agents trust tools. MCPShield helps inspect the configuration behind them. |
| 10–25 s | Official PyPI package, virtual environment, install and version | Install the qualified package nullvora-mcpshield. The public beta is rc5. |
| 25–40 s | Synthetic demo-mcp.json from FIRST_SCAN.md | This intentionally insecure fixture contains plaintext transport, privileged container settings and broad filesystem scope. We will not launch it. |
| 40–60 s | Run the static scan and show actual findings | Static scanning reports risky configurations without starting the configured MCP servers. Review rule IDs, severity and suggested remediations. |
| 60–75 s | Open generated HTML report | Reports help security teams review and document findings. A clean scan is not proof of safety. |
| 75–90 s | GitHub, feedback and early adopter links | Try your first scan and help us identify false positives and missed detections. |

Use the exact commands and fixture in [FIRST_SCAN.md](FIRST_SCAN.md). Record only synthetic data and actual output. Do not show a mockup as a live run. Avoid implying the optional stdio guard is an OS sandbox or that the beta ensures compliance.

Suggested title: MCPShield: first MCP security scan in 90 seconds.
Description: Open-source MCP security tooling by Nullvora. Try the verified public Python beta in a clean environment. https://github.com/Nullvora/MCPShield/blob/main/docs/FIRST_SCAN.md
