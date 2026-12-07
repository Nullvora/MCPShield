# MCPShield static configuration benchmark v1

A maintainer-authored, reproducible challenge corpus: 12 matched positive/negative pairs (24 cases) covering 10 distinct static rule IDs. This is a preliminary regression benchmark, not an independent evaluation, not a representative sample of real-world deployments, and not a measure of all 60 rules. No live servers, tools, network probes or configured commands are executed by the runner. Fixtures are synthetic.

## Run

From the repository root with Python 3.10+:

```bash
python -m venv .venv
# Activate the environment for your OS.
python -m pip install .
python benchmarks/run_static.py --output benchmark-results.json
```

CI runs the same harness and retains the JSON report. Use an isolated environment; dependencies must be installed first. The corpus deliberately includes unsafe settings as inert data. Never launch them.

Each case identifies one target rule and its expected presence/absence; unrelated rule findings are recorded but are not scored. Positive/negative labels are derived from documented rule intent and matched counterexamples, not from scanner results. A negative case only means that the target rule should not fire; it does not imply the entire configuration is safe. Precision, recall, accuracy, false-positive and false-negative rates use these target-rule decisions only. Undefined ratios are null. Any scan error invalidates aggregate metrics and fails execution; detection mismatches are recorded rather than hidden or silently relabeled. The median includes CLI startup and filesystem overhead, not just detection time. Hardware and dependency versions affect timing.

Results are preliminary and must not be generalized to production detection rates, adversarial robustness, runtime enforcement or comparative superiority. Contributions of independently designed benign and adversarial cases are welcome; use synthetic or redacted inputs and document the expected rule semantics before measuring. Do not submit real credentials or private configuration data.
