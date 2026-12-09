"""Adaptive AI supervisor: deterministic enforcement, optional advisory LLM.

This module never executes a proposed tool call. The independent Policy remains
an authority boundary; a model cannot grant permissions to itself.
"""
from __future__ import annotations
import hashlib, json, re, time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any
from .core import canonical, Principal, Policy

SENSITIVE = re.compile(r'(?i)(api[_-]?key|password|secret|token)\s*[:=]\s*[^\s,;}]+')

def scrub(value: str) -> str:
    return SENSITIVE.sub(lambda m: m.group(1)+'=[REDACTED]', value)[:2048]

@dataclass(frozen=True)
class Action:
    action: str
    resource: str
    arguments: dict[str, Any]
    tenant: str = 'local'

@dataclass(frozen=True)
class Decision:
    allowed: bool
    mode: str
    reason: str
    risk: float
    evidence: tuple[str, ...]
    baseline_digest: str

class WorkflowBaseline:
    """Approved workflows. Deny unexpected action/resource transitions in enforce mode."""
    def __init__(self, spec: dict):
        if not isinstance(spec, dict) or not isinstance(spec.get('workflows'), dict):
            raise ValueError('baseline requires workflows')
        self.spec = spec
        self.digest = hashlib.sha256(canonical(spec)).hexdigest()

    def score(self, workflow: str, history: list[tuple[str, str]], proposed: Action) -> tuple[float, tuple[str,...]]:
        config = self.spec['workflows'].get(workflow)
        if not config: return 1.0, ('unknown_workflow',)
        if proposed.tenant != config.get('tenant', 'local'): return 1.0, ('tenant_mismatch',)
        steps = config.get('steps', [])
        current = len(history)
        if current >= len(steps): return 1.0, ('workflow_complete',)
        for idx, pair in enumerate(history):
            if idx >= len(steps) or pair != (steps[idx].get('action'), steps[idx].get('resource')):
                return 1.0, ('history_mismatch',)
        expected = steps[current]
        if (proposed.action, proposed.resource) != (expected.get('action'), expected.get('resource')):
            return 1.0, ('unexpected_transition',)
        forbidden = config.get('forbidden_argument_keys', [])
        if any(k in proposed.arguments for k in forbidden): return 1.0, ('forbidden_argument_key',)
        return 0.0, ('baseline_match',)

class Supervisor:
    def __init__(self, policy: Policy, baseline: WorkflowBaseline, mode: str='enforce', threshold:float=0.5):
        if mode not in ('enforce','shadow'): raise ValueError('mode must be enforce or shadow')
        if not 0 <= threshold <= 1: raise ValueError('invalid threshold')
        self.policy, self.baseline, self.mode, self.threshold = policy, baseline, mode, threshold

    def review(self, principal: Principal, workflow: str, history: list[tuple[str,str]], proposed: Action) -> Decision:
        # The policy decision is final. Supervisor may only deny additional actions.
        if not self.policy.check(principal, proposed.action, proposed.resource):
            return Decision(False, self.mode, 'capability_denied', 1.0, ('policy_denied',), self.baseline.digest)
        risk, evidence = self.baseline.score(workflow, history, proposed)
        if self.mode == 'enforce' and risk >= self.threshold:
            return Decision(False, self.mode, 'supervisor_denied', risk, evidence, self.baseline.digest)
        return Decision(True, self.mode, 'authorized' if risk < self.threshold else 'shadow_alert', risk, evidence, self.baseline.digest)

class Dataset:
    """Explicit opt-in, scrubbed local records; never automatically train on raw secrets."""
    def __init__(self, path: Path, tenant: str):
        self.path, self.tenant = path, tenant
        path.parent.mkdir(parents=True, exist_ok=True)
    def append(self, workflow:str, action:Action, decision:Decision, consent:bool=False):
        if not consent: raise PermissionError('dataset collection requires consent')
        if action.tenant != self.tenant: raise PermissionError('cross-tenant data')
        event = {'timestamp':int(time.time()), 'tenant':self.tenant,'workflow':workflow,
                 'action':action.action,'resource':scrub(action.resource),
                 'argument_keys':sorted(action.arguments), 'allowed':decision.allowed,
                 'risk':decision.risk,'evidence':list(decision.evidence),
                 'baseline_digest':decision.baseline_digest}
        with self.path.open('a', encoding='utf-8') as f: f.write(json.dumps(event,sort_keys=True)+'\n')
        return event

class Evaluator:
    """Release gate: require all policy and supervisor cases to match expectations."""
    def __init__(self, supervisor:Supervisor): self.supervisor=supervisor
    def run(self, cases:list[dict], principals:dict[str,Principal]) -> dict:
        results=[]
        for i, case in enumerate(cases):
            principal=principals[case['agent_id']]
            a=Action(**case['proposed'])
            decision=self.supervisor.review(principal,case['workflow'],[tuple(p) for p in case.get('history',[])],a)
            passed=decision.allowed is case['expected_allowed']
            results.append({'case':i,'passed':passed,'decision':asdict(decision)})
        return {'passed':all(r['passed'] for r in results),'total':len(results),'results':results,
                'baseline_digest':self.supervisor.baseline.digest}

class OllamaAdvisor:
    """Optional non-authoritative analysis. No tool execution and no permission grants."""
    def __init__(self, url='http://127.0.0.1:11434', model='qwen3.6:27b', timeout=20):
        if url not in ('http://127.0.0.1:11434','http://localhost:11434'):
            raise ValueError('only loopback Ollama is permitted in reference mode')
        self.url, self.model, self.timeout=url,model,timeout
    def explain(self, workflow:str, action:Action, evidence:tuple[str,...])->str:
        import httpx
        payload={'model':self.model,'stream':False,'options':{'temperature':0},
                 'messages':[{'role':'system','content':'You are a defensive security reviewer. Summarize risk only. Do not propose executing commands. Never claim to authorize actions.'},
                             {'role':'user','content':json.dumps({'workflow':workflow,'action':action.action,
                                 'resource':scrub(action.resource),'argument_keys':sorted(action.arguments),
                                 'evidence':evidence})}]}
        try:
            with httpx.Client(timeout=self.timeout, trust_env=False) as client:
                response=client.post(self.url+'/api/chat',json=payload)
                response.raise_for_status()
                return scrub(str(response.json().get('message',{}).get('content','')))[:2048]
        except (httpx.HTTPError, ValueError, KeyError): return 'advisor_unavailable'
