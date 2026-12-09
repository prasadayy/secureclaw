# Threat model

## Assets
Model checkpoints, LoRA adapters, tokenizer/config, policy files, agent identity keys, credentials, tool permissions, audit logs, runtime state.

## Adversaries
Compromised model publisher or distribution mirror; malicious fine-tuning contributor; untrusted tool response; malicious local process; compromised agent; attacker with access to model artifact store. Host administrator/kernel compromise is outside this reference implementation's protection boundary.

## Trust boundaries
1. Model checkpoint bytes are untrusted until verified against a signed, independently approved manifest.
2. LLM output and tool proposals are always untrusted even for a verified model.
3. The decision service is outside the LLM, but must be separately protected from local process access and tampering.
4. A valid signature establishes who approved bytes, not that those bytes are benign.
5. Runtime attestation and OS-enforced capability restrictions are separate from file hashing.

## Representative attack paths
- Modified GGUF with original tag: deny by digest mismatch.
- Malicious signed upstream checkpoint: signatures alone cannot detect; require trusted review, scanning, and behavioral tests.
- Triggered model suggests remote execution: policy denies unless explicitly authorized; production executor must enforce.
- Tool-response prompt injection: treat tool output as data, not policy or instruction.
- Agent spoofing: signed/MAC-bound short-lived tokens; stronger workload identity required for production.
- Local root compromise: cannot be reliably contained by this user-space prototype.

## Residual risks
TOCTOU between artifact hashing and model loading; signing-key theft; malicious approved checkpoint; permissive policies; local API abuse; untrusted host/OS; denial-of-service; forged logs if attacker controls disk; model memory modification; untrusted model conversion pipeline. Do not claim FIPS or enterprise compliance.
