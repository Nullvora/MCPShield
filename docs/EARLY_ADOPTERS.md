# MCPShield early adopter programme

Help shape open-source security tooling for MCP and agentic AI. We invite developers, AI architects, security engineers, governance practitioners and teams to evaluate the public beta in a controlled non-production environment.

Participation is voluntary and free. There is no purchase, service-level agreement, certification or requirement to disclose internal systems. This is an evaluation programme, not a claim of production readiness or regulatory compliance.

## Start here

1. Follow [the five-minute synthetic demo](FIRST_SCAN.md) using the official PyPI package in a clean environment.
2. Optionally run a static scan of an explicitly authorized configuration. Keep the report local and review findings with your team.
3. Share one useful finding, incorrect finding, missed detection or onboarding problem using the [product feedback form](https://github.com/Nullvora/MCPShield/issues/new?template=product_feedback.yml).
4. If you want to help evaluate a rule independently, join the [community benchmark challenge](https://github.com/Nullvora/MCPShield/issues/29).

Never launch the insecure demonstration fixture. Do not run live inspection or a runtime guard against untrusted servers without appropriate isolation. Read [known limitations](LIMITATIONS.md).

## Evaluation tracks

| Track | Scope | Evidence |
|---|---|---|
| Developer first scan | Synthetic fixture; optionally authorized static config | Version, platform, elapsed time, useful or incorrect finding |
| Security review | Selected static rules and matched benign/adversarial synthetic cases | Expected vs observed target rule, rationale, sanitized reproduction |
| Enterprise discovery | Non-production architecture and control requirements | Desired integrations, audit requirements, approval workflow and acceptance criteria |

Tool-definition pinning checks selected metadata, not server behavior. Audit chains are tamper-evident within their documented assumptions, not immutable storage. The optional stdio guard is defense in depth, not a sandbox. Do not deploy the beta in production solely on the basis of these evaluations.

## Expression of interest

For an individual evaluation or an exploratory team pilot, use the [early adopter interest form](https://github.com/Nullvora/MCPShield/issues/new?template=early_adopter.yml). GitHub issues are public. Provide only non-sensitive information, optionally using an alias, and omit organization name if preferred. Do not include email addresses, customer data, secrets, private configurations, raw audit logs or vulnerability details. Contact details and internal architecture should be exchanged only through an agreed private channel. Report vulnerabilities through [SECURITY.md](../SECURITY.md).

## Proposed pilot structure

- Agree scope, authorization, isolated environment, data handling and exit criteria before any evaluation.
- Establish baseline and expected findings; perform a synthetic first scan, then any agreed authorized static scan.
- Review false positives and missed detections, logging requirements, operational friction and unmet controls.
- Document limitations, reproducible findings and next steps. Either party may stop; no production deployment or commercial commitment is implied.

Maintainers will review submissions as capacity permits. Recognition is optional and requires consent. No guaranteed support response, payment or bounty is offered. Initial working goals: 10 active testers and 3 qualified team discovery conversations, not achieved results.
