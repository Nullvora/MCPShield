# Developer adoption: first 30 days

Objective: useful first scans and external contributions, not inflated stars or security claims. Baseline at 2026-12-07: 4 GitHub stars, 0 forks. Install counts, traffic and conversion are not yet measured. No telemetry is added to the CLI.

## Weekly sequence

| Week | Content and outreach | CTA |
|---|---|---|
| 1 | LinkedIn founder update, Reddit follow-up where permitted, X technical post | Install rc5 and complete first scan |
| 2 | Short recorded demo using synthetic config and HTML report | Submit one useful or incorrect finding |
| 3 | Static benchmark walkthrough and invitation for independently designed test cases | Propose one paired test case |
| 4 | Publish feedback roundup with real counts, accepted fixes and open limitations | Contribute, retry, or volunteer for a pilot |

Publish from authorized accounts only. Avoid repeated announcements, automated unsolicited DMs, paid engagement and cross-posting against community rules. Respond to technical criticism directly and disclose maintainer affiliation.

## Draft launch follow-up

MCPShield is now on PyPI as nullvora-mcpshield. The public beta has passed installation and HTML reporting checks on Windows, macOS and Linux. Try a local static scan in five minutes: https://github.com/Nullvora/MCPShield/blob/main/docs/FIRST_SCAN.md

No API key required for static scans. I am looking for developers and security practitioners willing to share one useful finding, false positive or missed detection. Please use synthetic/redacted examples: https://github.com/Nullvora/MCPShield/issues/new?template=product_feedback.yml

## Measure weekly

Record GitHub stars, forks, unique visitors/clones if owner traffic is available, PyPI download estimates (not unique installs), voluntary first-scan reports, unique external contributors, accepted external cases, and median time to first useful result when reported. Keep unavailable data blank rather than estimating it. Never infer successful installations from download counts.

First 30-day working targets: 25 stars, 10 voluntary first-scan reports, 3 external contributors, 5 external benchmark cases. Review weekly; these are goals, not current metrics. Public claims must link to a specific reproducible run and state its limitations.

## Demo recording (60–90 seconds)

Use a clean Python environment and the synthetic first-scan guide. Show package name and version, static scan, findings, HTML report and the feedback link. No actual secrets, private configs or live tool execution. Record real output; do not claim an illustrative mockup is a live run.
