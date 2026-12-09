# v0.4 Requirement / implementation / verification matrix

| ID | Requirement | Implementation | Verification | Status |
|---|---|---|---|---|
| SC-041 | Signed model provenance and integrity | `core.sign_manifest`, `verify_manifest`, `verify_artifacts` | `test_signed_manifest_and_path_traversal` | Partial: local signing only |
| SC-042 | Approved model registry | `Registry` | `test_042_model_name_spoof` | Reference |
| SC-043 | Bind agent identity to model | `Identity`, `Policy` | `test_049_identity_spoof` | Reference |
| SC-044 | Independently authorize privileged actions | `Policy`, `/v1/propose` | `test_043_privilege_denied` | Decision only; executor pending |
| SC-045 | Detect artifact tampering | `Registry.validate` | `test_041_model_tamper`, `test_046_post_approval_modification` | Artifact-level only |
| SC-046 | Detect suspicious model weight changes | `scanner` | `test_050_scanner` | Diff-only, no backdoor classifier |
| SC-047 | Detect malicious behavioral triggers | `Monitor` | `test_044_trigger_cannot_grant_capability` | Policy denial only; behavioral detection pending |
| SC-048 | Runtime attestation | Architecture documented | None | Not implemented |
| SC-049 | Quarantine and rollback | `Monitor`, `Registry.revoke` | `test_048_quarantine` | Quarantine/revoke; rollback pending |
| SC-050 | Tamper-evident evidence | `Audit` | `test_audit_chain` | Local hash chain; external anchor pending |
| SC-051 | Secure updates and adapters | manifest covers adapters | `test_047_adapter_tamper` | Artifact validation; update pipeline pending |
| SC-052 | Continuous adversarial tests | `tests/` | `pytest -q` | Local test suite; CI integration pending |

## Release gates

**Dev demonstration:** all pytest tests pass; invalid signatures fail; modified model files fail; unauthorized tool proposals are denied; audit verifies.

**Production security gate (NOT MET):** enforced OS sandbox; sealed model loading; hardware-rooted attestations; key rotation and revocation; durable quarantine; approved-model rollback; signed release pipeline; external audit anchoring; multi-tenant isolation; authenticated API transport; fuzzing, threat-led pen test, and independent security review.

## Applied Compute-inspired adaptive supervision (v0.6 reference)

- SC-065: Independent supervisory model per application — advisory Ollama interface; training not implemented.
- SC-066: Approved workflow baselines — implemented with explicit ordered action/resource steps.
- SC-067: Pre-execution tool supervision — implemented as a decision API; executor integration pending.
- SC-068: Behavioral deviation detection — implemented as deterministic workflow transition checks; learned anomaly models pending.
- SC-069: Multiple model providers — loopback Ollama advisory adapter only; other providers pending.
- SC-070: Privacy-controlled evaluation datasets — opt-in, tenant-scoped, metadata-only local JSONL implemented.
- SC-071: Evaluation release gates — deterministic case suite implemented; deployment integration pending.
- SC-072: Controlled post-training — not implemented; require separate audited pipeline.
- SC-073: Shadow mode — implemented; deterministic policy denials still enforced.
- SC-074: Version tracking — baseline SHA-256 included in decisions; complete signed release bundle pending.
- SC-075: Tenant isolation — tenant checks for baseline/dataset; OS-level isolation pending.
- SC-076: Deterministic fallback — policy remains authoritative, Ollama advisor cannot grant access.

Security caveat: shadow mode permits supervisor-flagged but policy-allowed actions; use only with a separate safe executor or dry-run. Never expose this reference supervisor as an authorization service to untrusted clients without authentication, OS isolation, and audited policy provisioning.
