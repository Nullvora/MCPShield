# Drift Intelligence — 1.1.1rc3 candidate

Every changed observed tool definition in a lock-backed runtime session produces a `pin_drift` audit event, including accepted cosmetic changes, repeated observations, changes blocked by independent policy checks, and a return to baseline. Events include the original and observed full-definition SHA-256 hashes, legacy pin digests, previous observed hash (when retained), classification, and decision. The original pin is never updated by the guard or by inspection expiry.

Default `tools.drift_evidence: fields` records a baseline-relative field delta consisting of before/after hashes and presence, not plaintext. Unknown metadata keys are aggregated, and title padding counts are recorded only for the narrowly allowed title case. Set `drift_evidence: hashes` to omit field-level deltas. These are privacy-preserving structural diffs, not reconstructable text diffs. Keep reviewed baselines and securely capture raw inventories separately if plaintext forensic reconstruction is required. Hashes can reveal equality and permit guessing low-entropy values; protect logs. Existing tool names and unrelated audit fields can still be sensitive.

The original legacy pin digest covers selected fields; the additional full-definition hashes correlate observations, but do not retroactively authenticate unknown fields in old lock files. Strict enforcement retains its existing digest scope; adaptive checks complete definitions. A strict-mode unknown-metadata change is logged even when allowed. No behavior attestation is implied.

`mcpshield audit drift session1.jsonl session2.jsonl` exports verified JSONL records in input-file/record order. Group by server, tool and baseline_hash, and use timestamps with clock-skew caution. This is offline cross-session correlation, not a hosted monitor. Verify with the appropriate MCPSHIELD_AUDIT_KEY for signed logs. A hash chain alone cannot prove completeness, detect tail deletion, or defend against a privileged writer. Preserve external checkpoints. Snapshot copies require temporary disk space. New drift evidence is never sent to OTLP by this feature.

Every changed observation is retained even if a cosmetic alert is deduplicated. The previous-observation cache is bounded to 4096 tool names; later names still produce drift events but may lack previous hashes. Rate and retention controls belong to the operator; repeated drift increases log size.

## Explicit approval

Existing lock files are no longer overwritten by the pin CLI. Create a candidate in a new path using `mcpshield pin --lock candidate.lock ...` (only in a sandbox or with a reviewed server). Inspect and compare the complete contents offline. Compute exact SHA-256 file digests, then run:

```bash
mcpshield approve-lock original.lock candidate.lock approved.lock \
  --current-sha256 sha256:ORIGINAL_HEX \
  --candidate-sha256 sha256:CANDIDATE_HEX
```

This checks exact reviewed bytes and lock structure, creates a new exclusive output file, and preserves both inputs. Select the new lock explicitly on the next guard session. The command is an operator acknowledgement, not a signature or identity proof. Access control and external signed manifests remain follow-up work. Never automatically approve an untrusted server's candidate. The Python write_lock API is unchanged for existing integrations.

## Boundaries

Only observed listings are inspected. Freshness is client-driven, not continuous polling. No incremental behavior changes invisible in metadata can be detected. No independent detection-accuracy claim is made. See LIMITATIONS.md.
