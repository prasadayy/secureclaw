# SecureClaw v0.4 — Model Trust Reference Implementation

This is a **research / development reference**, NOT a production-ready agent isolation product. It enforces signed checkpoint manifests, local allowlisted model registration, short-lived model-bound agent tokens, fail-closed action *decisions*, a hash-chained audit log, quarantine on repeated policy denials, checkpoint byte comparison, and optional safetensors tensor-difference scanning.

**Important:** `/v1/propose` is a policy-decision API. It deliberately does **not** execute tools. A production deployment needs a separate OS-sandboxed execution broker that cannot be bypassed, mutually authenticated client transport, isolated key management, external audit anchoring, and proper model loading enforcement. Do not treat a decision API as an OS sandbox. The service is bound to localhost, but other local processes can reach it; never expose port 8787 externally.

## Installation (Windows 11 / PowerShell)

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e ".[test]"
secureclaw --home .secureclaw init
pytest -q
```

Linux/macOS: `python3 -m venv .venv && source .venv/bin/activate && pip install -e '.[test]'`.

## Local model approval walkthrough

For the demo, use a small **copy** of a model file. Never approve arbitrary downloads based only on their names. Copy a verified model file into `.secureclaw/models/`, for example `demo.gguf`. Then:

```powershell
secureclaw --home .secureclaw manifest demo-model demo.gguf
secureclaw --home .secureclaw approve .secureclaw/demo-model.manifest.json
secureclaw --home .secureclaw issue demo-agent demo-model
```

The `issue` command prints a **manifest digest** and an ephemeral token. Edit `.secureclaw/policy.json` (administrator-controlled; never agent-writable) to bind the agent to that digest:

```json
{
  "agents": {
    "demo-agent": {
      "model_id": "demo-model",
      "model_digest": "REPLACE_WITH_PRINTED_64_HEX_MANIFEST_DIGEST",
      "capabilities": { "file.read": ["public.txt"] }
    }
  }
}
```

Start the local decision service:

```powershell
secureclaw --home .secureclaw serve
```

In a second shell, POST a proposal with the issued token:

```powershell
$body = @{token="PASTE_TOKEN";action="file.read";resource="public.txt"} | ConvertTo-Json
Invoke-RestMethod -Uri http://127.0.0.1:8787/v1/propose -Method Post -ContentType 'application/json' -Body $body
```

Change `action` to `shell.exec` and `resource` to `powershell`: the response should deny it. After three consecutive denials the in-memory agent monitor quarantines the agent until service restart. For durable incident response, also revoke the model with `secureclaw --home .secureclaw revoke demo-model`.

The service checks model files on every decision; this is intentionally expensive for large checkpoints and **not sufficient to prevent a local race or bypass**. Production deployments should validate once before sealed load and enforce that the runtime can only access an immutable, approved checkpoint; periodically re-attest via an independent trust chain.

## Scanning

```powershell
secureclaw --home .secureclaw compare baseline.gguf candidate.gguf
```

Optional safetensors tensor-diff scanner:

```powershell
pip install safetensors torch
python -c "from secureclaw.scanner import compare_tensors; from pathlib import Path; print(compare_tensors(Path('baseline.safetensors'),Path('candidate.safetensors')))"
```

This only identifies differences, **not malicious intent**. The scanner does not detect all neuron-level backdoors. Do not load untrusted PyTorch pickle checkpoints.

## Ollama integration

Ollama tags and model names are **not** cryptographic identities. The model registry does not automatically intercept Ollama model loading. To integrate safely, use a dedicated supervisor that maps the Ollama model's actual blobs, GGUF, tokenizer, adapters, and runtime configuration into a signed manifest, validates them against trusted publisher provenance, and prevents bypass of the policy broker. Until that supervisor exists, this is a standalone policy reference, not a complete secure Ollama deployment. Do not copy your private model data or secrets into logs.

## Security limitations and roadmap

- **SC-041/042:** signed manifest, artifact hash verification, SQLite registry; local signing key is not hardware-protected. No publisher certificate chain or rollback protection.
- **SC-043:** HMAC identity token bound to exact manifest digest, but no hardware-backed workload identity or token revocation list.
- **SC-044:** independent fail-closed action decision; OS-level enforcement is **not implemented**.
- **SC-045:** rehash at decision time; no continuous GPU memory measurement.
- **SC-046:** hash comparison and optional safetensors tensor differences; no validated neural backdoor detector.
- **SC-047:** deny-by-default actions and repeated-denial monitor; no statistical trigger detection or reference-model comparison.
- **SC-048:** runtime attestation is **not implemented**. TPM/TEE measured boot integration is a separate engineering milestone.
- **SC-049:** in-memory agent quarantine and persistent model revocation; automatic rollback/recovery is **not implemented**.
- **SC-050:** local hash-chained audit; external append-only anchoring and secure log forwarding not implemented.
- **SC-051:** adapters can be included in signed manifests; secure fine-tuning/update CI is **not implemented**.
- **SC-052:** regression tests for integrity, spoofing, denial, quarantine and audit; no real neuron-backdoor exploit evaluation.

See `docs/REQUIREMENTS.md` and `docs/THREAT_MODEL.md`. Avoid running the service as Administrator/root. Restrict `.secureclaw` ACLs, and move keys to TPM/HSM/KMS for real deployments. Never give the LLM direct access to signing keys, registry DB, policy file, or an unrestricted tool execution path.


## v0.5 Security Reasoning extension
See [docs/SECURITY_REASONING_V05.md](docs/SECURITY_REASONING_V05.md) for the bounded, offline reasoning reference implementation, tests, and remaining roadmap.

## v0.6 Adaptive AI Supervisor

This release adds an Applied Compute-inspired **supervisory AI architecture**: approved workflow baselines, deterministic pre-execution review, shadow mode, optional local Ollama advisory explanations, privacy-controlled evaluation metadata, and release-gate tests. See `docs/APPLIED_COMPUTE_V06.md` and `docs/REQUIREMENTS.md` for requirements SC-065–SC-076, limitations, and an example. The module is `secureclaw/supervisor.py`. This is a reference subsystem, not a complete secure training platform.
