"""Reference API: localhost only. NEVER expose to an untrusted network."""
import json, os, time
from pathlib import Path
from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel, Field
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from .core import Registry, Identity, Policy, Audit, Monitor, canonical

class Proposal(BaseModel):
    token:str
    action:str
    resource:str
    payload:str=Field(default='',max_length=4096)

class AppState:
    def __init__(self,home:Path):
        self.home=home
        self.registry=Registry(home/'registry.sqlite')
        self.identity=Identity(bytes.fromhex((home/'identity.key').read_text().strip()))
        self.public=Ed25519PublicKey.from_public_bytes((home/'signer.pub').read_bytes())
        self.policy=Policy(json.loads((home/'policy.json').read_text()))
        self.audit=Audit(home/'audit.jsonl')
        self.monitor=Monitor()
        self.quarantined=set()
        self.model_root=home/'models'

def create_app(home:Path)->FastAPI:
    state=AppState(home)
    app=FastAPI(title='SecureClaw v0.4 reference policy broker')
    @app.post('/v1/propose')
    def propose(req:Proposal):
        try: principal=state.identity.verify(req.token)
        except PermissionError: raise HTTPException(401,'invalid identity')
        allowed=False;reason='denied'
        if principal.agent_id in state.quarantined: reason='quarantined'
        else:
            try:
                manifest=state.registry.validate(principal.model_id,state.model_root,state.public)
                import hashlib
                if principal.model_digest!=hashlib.sha256(canonical(manifest)).hexdigest(): reason='model binding mismatch'
                elif state.policy.check(principal,req.action,req.resource):
                    allowed=True;reason='approved'
                else:reason='policy denied'
            except (PermissionError,ValueError) as e:reason=str(e)
        alert=state.monitor.record(principal.agent_id,allowed)
        if alert:state.quarantined.add(principal.agent_id)
        state.audit.append({'agent_id':principal.agent_id,'model_id':principal.model_id,'action':req.action,'resource':req.resource,'allowed':allowed,'reason':reason,'quarantined':alert})
        # Deliberately NO generic shell, HTTP, filesystem-write, or secret-extraction executor.
        # A production executor must separately enforce scoped OS/network permissions.
        return {'allowed':allowed,'reason':reason,'quarantined':principal.agent_id in state.quarantined}
    @app.get('/health')
    def health():return {'status':'ok','audit_valid':state.audit.verify()}
    return app
