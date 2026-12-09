"""v0.5 bounded security investigation engine. No network or execution privileges.

Evidence and hypotheses are DATA, never instructions. A model adapter may suggest
findings, but cannot authorize tests, edit policies, or execute commands.
"""
from __future__ import annotations
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Iterable
import hashlib, json, re, time

CAPABILITIES = frozenset({'filesystem.read','network.approved','secrets.read','process.execute','model.load','policy.write'})
RULES = (
 ('SC-054-A','critical','Unrestricted tool execution',r'(?i)(subprocess\.(run|popen)|os\.system\s*\(|shell\s*=\s*True)', 'process.execute'),
 ('SC-054-B','high','Hard-coded credential indicator',r'(?i)(api[_-]?key|password|secret)\s*[:=]\s*[\"\'][^\"\']{8,}[\"\']', 'secrets.read'),
 ('SC-054-C','high','Potential unsafe deserialization',r'(?i)\bpickle\.loads?\s*\(', 'filesystem.read'),
 ('SC-054-D','medium','Potential dynamic code evaluation',r'\b(eval|exec)\s*\(', 'process.execute'),
)
@dataclass(frozen=True)
class Evidence:
    source: str
    sha256: str
    excerpt: str
    line: int
    provenance: str = 'local-file'

@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    evidence: Evidence
    capability: str
    confidence: str = 'heuristic-unverified'
    status: str = 'needs-human-review'

@dataclass(frozen=True)
class TestProposal:
    finding_rule: str
    test_id: str
    description: str
    mode: str = 'proposal-only'

class ScopeError(ValueError): pass

class Investigator:
    def __init__(self, root: Path, max_files: int = 250, max_bytes: int = 1_000_000):
        self.root = root.resolve(strict=True)
        self.max_files = max_files
        self.max_bytes = max_bytes

    def inspect(self, paths: Iterable[str]) -> list[Finding]:
        results=[]
        paths=list(paths)
        if len(paths)>self.max_files: raise ScopeError('file budget exceeded')
        for name in paths:
            candidate=self.root/name
            if candidate.is_symlink(): raise ScopeError('symlink prohibited')
            path=candidate.resolve(strict=True)
            if not path.is_relative_to(self.root) or not path.is_file():
                raise ScopeError('outside approved scope or symlink')
            if path.stat().st_size>self.max_bytes: raise ScopeError('file size budget exceeded')
            raw=path.read_bytes()
            source=path.relative_to(self.root).as_posix()
            sha=hashlib.sha256(raw).hexdigest()
            for number,line in enumerate(raw.decode('utf-8',errors='replace').splitlines(),1):
                for rid,severity,title,pattern,cap in RULES:
                    if re.search(pattern,line):
                        # Do not store secret values or attacker-controlled raw text in reports.
                        excerpt=f'matched {rid}; content redacted'
                        results.append(Finding(rid,title,severity,Evidence(source,sha,excerpt,number),cap))
        return results

def propose_tests(findings: Iterable[Finding]) -> list[TestProposal]:
    return [TestProposal(f.rule_id, f'{f.rule_id}:{f.evidence.source}:{f.evidence.line}',
        f'In an isolated fixture, verify that {f.capability} requires explicit policy authorization') for f in findings]

def correlate(findings: Iterable[Finding]) -> dict:
    items=list(findings)
    return {'total':len(items),'by_severity':{level:sum(f.severity==level for f in items) for level in ('critical','high','medium','low')},
            'capabilities':sorted(set(f.capability for f in items)),
            'review_required':len(items)}

def export_report(findings: Iterable[Finding], target: Path) -> None:
    findings=list(findings)
    payload={'schema':'secureclaw.reasoning.v1','generated_at':int(time.time()),
             'findings':[asdict(f) for f in findings], 'summary':correlate(findings),
             'test_proposals':[asdict(t) for t in propose_tests(findings)]}
    target.write_text(json.dumps(payload,indent=2,sort_keys=True),encoding='utf-8')
