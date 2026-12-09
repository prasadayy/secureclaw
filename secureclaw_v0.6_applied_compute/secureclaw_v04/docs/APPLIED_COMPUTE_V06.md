# SecureClaw v0.6 — Applied Compute-inspired supervisory AI

Palo Alto Networks announced a definitive agreement to acquire Applied Compute on 2026-11-18. The acquisition is **not yet closed**. Applied Compute is a post-training and inference platform for open-weight models; it is not itself a publicly documented autonomous vulnerability-scanning product. Palo Alto's public strategy includes training application models and supervisory models together.

Sources:
- https://investors.paloaltonetworks.com/news-releases/news-release-details/palo-alto-networks-acquire-applied-compute-bringing-secure-open
- https://investors.paloaltonetworks.com/static-files/633a3ac1-9b2a-4ab6-b12e-ae2ad9e74006

## Design

`secureclaw.supervisor` implements a baseline-driven pre-execution decision layer, with optional Ollama-based *advisory* explanation. An LLM may never allow a denied action. Independent capability policy takes precedence over the supervisor, including in shadow mode.

## Quick example

```python
from secureclaw.core import Policy, Principal
from secureclaw.supervisor import WorkflowBaseline, Supervisor, Action

p = Principal('agent1', 'model1', 'a'*64, 9999999999)
policy = Policy({'agents':{'agent1':{'model_id':'model1','model_digest':'a'*64,'capabilities':{'filesystem.read':['/safe']}}}})
baseline = WorkflowBaseline({'workflows':{'audit':{'tenant':'local','steps':[{'action':'filesystem.read','resource':'/safe'}]}}})
supervisor = Supervisor(policy, baseline, mode='enforce')
print(supervisor.review(p,'audit',[],Action('filesystem.read','/safe',{})))
```

## Test

`python -m pytest -q`

## Limitations

- Workflow baseline is explicitly configured, **not learned**; post-training and automatic learning are future work.
- Ollama advisory output is untrusted and does not change authorization.
- No OS-level execution sandbox, runtime attestation, tenant virtualization, or secure external model gateway is supplied.
- The decision object is not a capability token and must not be used as an authorization proof by an unrelated executor.
- Dataset redaction is metadata-only; resource names may still reveal sensitive information. Encrypt and enforce filesystem permissions for production.
- Evaluation tests are synthetic; they do not establish resistance to all model-weight backdoors.
