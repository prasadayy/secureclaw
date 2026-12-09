# SecureClaw v0.5: evidence-first security reasoning

Inspired by Applied Compute's custom-eval/model-routing/continuous-improvement approach and Parallel's provenance-backed retrieval. This code does not integrate with either vendor and does not claim their security features.

## Implemented reference slice
- SC-054: deterministic, bounded static attack-surface indicators (heuristics, not vulnerability proof).
- SC-055: local-file evidence with SHA-256 and line references; redacted excerpts.
- SC-057: inert test proposals; never executes exploits.
- SC-058: every finding marked `needs-human-review`, with `heuristic-unverified` confidence.
- SC-060: basic finding counts and capability correlations.
- SC-064: JSON report with evidence and review status.

## Planned / not implemented
- SC-053: multi-agent orchestration and identity-separated agents.
- SC-056: risk-based LLM routing and cost budgets.
- SC-055: authenticated external evidence retrieval with citation validation.
- SC-057: isolated adversarial test executor.
- SC-059: patch generation and regression validation.
- SC-061: controlled feedback loop and versioned evaluation sets.
- SC-062: cross-agent investigations with provenance validation.
- SC-063: customer VPC / multitenant isolation.

## Usage
```python
from pathlib import Path
from secureclaw.reasoning import Investigator, export_report
root=Path('/path/to/authorized/repo')
findings=Investigator(root).inspect(['src/main.py'])
export_report(findings, Path('security-findings.json'))
```
Only scan repositories you own or are authorized to assess. The engine is offline, read-only, and does not execute commands. Never treat a regex match as confirmed exploitation. Model-generated claims should enter the same untrusted-evidence pipeline.

## Security architecture
1. Source ingestion: explicit allowlisted files, bounded sizes, SHA-256.
2. Threat reasoning: produce hypotheses; do not grant capabilities.
3. Evidence validation: require independent evidence and human review for claims.
4. Test approval: separate identity, policy, sandbox, and scope authorization.
5. Remediation: propose diffs; only trusted CI/humans merge and deploy.
6. Feedback: curate verified cases and measure precision, recall, false positives, and cost before model updates.

## Recommended release gates
- Reject traversal/symlink escape and over-budget scans.
- Preserve evidence digests and avoid leaking detected secrets into reports.
- Verify test proposals cannot execute tools.
- Ensure no LLM can approve its own tests or change policies.
- Validate tenant separation and audit integrity before production use.
