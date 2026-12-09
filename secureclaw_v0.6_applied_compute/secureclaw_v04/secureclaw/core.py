"""SecureClaw security primitives. No LLM-controlled inputs grant authority."""
from __future__ import annotations
import base64, hashlib, hmac, json, os, secrets, sqlite3, time
from pathlib import Path
from dataclasses import dataclass
from typing import Any
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

def digest(path: Path) -> str:
    h=hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
    return h.hexdigest()

def sign_manifest(manifest: dict, private: Ed25519PrivateKey) -> dict:
    body={k:v for k,v in manifest.items() if k!='signature'}
    return {**body,'signature':base64.b64encode(private.sign(canonical(body))).decode()}

def verify_manifest(manifest: dict, public: Ed25519PublicKey) -> bool:
    try:
        body={k:v for k,v in manifest.items() if k!='signature'}
        public.verify(base64.b64decode(manifest['signature'],validate=True),canonical(body))
        return True
    except (ValueError,KeyError,TypeError,Exception): return False

def verify_artifacts(manifest: dict, root: Path) -> tuple[bool,list[str]]:
    errors=[]
    root=root.resolve()
    artifacts=manifest.get('artifacts',{})
    if not isinstance(artifacts,dict) or not artifacts: return False,['no artifacts']
    for name,expected in artifacts.items():
        if not isinstance(name,str) or not isinstance(expected,str) or len(expected)!=64: errors.append('invalid manifest entry');continue
        file=(root/name).resolve()
        if not file.is_relative_to(root) or not file.is_file() or file.is_symlink(): errors.append(f'invalid artifact: {name}');continue
        if not hmac.compare_digest(digest(file),expected.lower()): errors.append(f'digest mismatch: {name}')
    return not errors,errors

class Registry:
    def __init__(self,path: Path):
        self.path=path
        self.db=sqlite3.connect(path)
        self.db.execute('CREATE TABLE IF NOT EXISTS approved (model_id TEXT PRIMARY KEY, manifest_digest TEXT NOT NULL, manifest TEXT NOT NULL)')
        self.db.execute('CREATE TABLE IF NOT EXISTS revoked (model_id TEXT PRIMARY KEY, reason TEXT NOT NULL)')
        self.db.commit()
    def approve(self,manifest:dict,public:Ed25519PublicKey,root:Path):
        if not verify_manifest(manifest,public): raise ValueError('invalid manifest signature')
        ok,errors=verify_artifacts(manifest,root)
        if not ok: raise ValueError('; '.join(errors))
        model_id=manifest['model_id']
        if not isinstance(model_id,str) or not model_id: raise ValueError('missing model ID')
        md=hashlib.sha256(canonical(manifest)).hexdigest()
        self.db.execute('INSERT INTO approved VALUES (?,?,?) ON CONFLICT(model_id) DO UPDATE SET manifest_digest=excluded.manifest_digest,manifest=excluded.manifest',(model_id,md,canonical(manifest).decode()))
        self.db.execute('DELETE FROM revoked WHERE model_id=?',(model_id,))
        self.db.commit()
        return md
    def validate(self,model_id:str,root:Path,public:Ed25519PublicKey)->dict:
        if self.db.execute('SELECT 1 FROM revoked WHERE model_id=?',(model_id,)).fetchone(): raise PermissionError('model revoked')
        row=self.db.execute('SELECT manifest_digest,manifest FROM approved WHERE model_id=?',(model_id,)).fetchone()
        if not row: raise PermissionError('model not approved')
        md,raw=row; manifest=json.loads(raw)
        if not hmac.compare_digest(hashlib.sha256(canonical(manifest)).hexdigest(),md): raise PermissionError('registry integrity failure')
        if not verify_manifest(manifest,public): raise PermissionError('signature failure')
        ok,errors=verify_artifacts(manifest,root)
        if not ok: raise PermissionError('; '.join(errors))
        return manifest
    def revoke(self,model_id:str,reason:str):
        self.db.execute('INSERT OR REPLACE INTO revoked VALUES (?,?)',(model_id,reason));self.db.commit()

@dataclass(frozen=True)
class Principal:
    agent_id:str
    model_id:str
    model_digest:str
    expires:int

class Identity:
    def __init__(self,secret:bytes):
        if len(secret)<32: raise ValueError('identity secret too short')
        self.secret=secret
    def issue(self,agent_id:str,model_id:str,model_digest:str,ttl:int=300)->str:
        if not (agent_id and model_id and len(model_digest)==64 and 0<ttl<=3600):raise ValueError('invalid identity fields')
        payload={'agent_id':agent_id,'model_id':model_id,'model_digest':model_digest,'expires':int(time.time())+ttl,'nonce':secrets.token_hex(16)}
        body=base64.urlsafe_b64encode(canonical(payload)).decode().rstrip('=')
        mac=hmac.new(self.secret,body.encode(),hashlib.sha256).hexdigest()
        return body+'.'+mac
    def verify(self,token:str)->Principal:
        try:
            body,mac=token.split('.')
            expected=hmac.new(self.secret,body.encode(),hashlib.sha256).hexdigest()
            if not hmac.compare_digest(mac,expected): raise PermissionError('invalid token')
            data=json.loads(base64.urlsafe_b64decode(body+'='*(-len(body)%4)))
            if int(data['expires'])<=time.time():raise PermissionError('expired token')
            return Principal(data['agent_id'],data['model_id'],data['model_digest'],data['expires'])
        except (ValueError,KeyError,TypeError) as e:raise PermissionError('invalid token') from e

class Audit:
    """Hash-chained local evidence; anchor the head externally for tamper evidence."""
    def __init__(self,path:Path):
        self.path=path
        path.parent.mkdir(parents=True,exist_ok=True)
    def append(self,event:dict)->str:
        prev='0'*64
        if self.path.exists():
            lines=self.path.read_text().splitlines()
            if lines:prev=json.loads(lines[-1])['hash']
        record={'ts':int(time.time()),'prev':prev,'event':event}
        record['hash']=hashlib.sha256(canonical(record)).hexdigest()
        with self.path.open('a') as f:
            f.write(canonical(record).decode()+'\n');f.flush();os.fsync(f.fileno())
        return record['hash']
    def verify(self)->bool:
        prev='0'*64
        if not self.path.exists():return True
        try:
            for line in self.path.read_text().splitlines():
                rec=json.loads(line);h=rec.pop('hash')
                if rec['prev']!=prev or not hmac.compare_digest(hashlib.sha256(canonical(rec)).hexdigest(),h):return False
                prev=h
            return True
        except Exception:return False

class Policy:
    """Exact allowlist; caller cannot specify permissions or approval grants."""
    def __init__(self,rules:dict): self.rules=rules
    def check(self,principal:Principal,action:str,resource:str)->bool:
        agent=self.rules.get('agents',{}).get(principal.agent_id,{})
        if agent.get('model_id')!=principal.model_id or agent.get('model_digest')!=principal.model_digest:return False
        return resource in agent.get('capabilities',{}).get(action,[])

class Monitor:
    def __init__(self,threshold:int=3):self.counts={};self.threshold=threshold
    def record(self,agent_id:str,allowed:bool)->bool:
        self.counts[agent_id]=0 if allowed else self.counts.get(agent_id,0)+1
        return self.counts[agent_id]>=self.threshold
