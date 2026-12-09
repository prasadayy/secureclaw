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
    def __init__(self, path: Path):
        self.path = path
        self.db = sqlite3.connect(
            path,
            check_same_thread=False
        )
        self.db.execute(
            'CREATE TABLE IF NOT EXISTS approved (model_id TEXT PRIMARY KEY, manifest_digest TEXT NOT NULL, manifest TEXT NOT NULL)'
        )
        self.db.execute(
            'CREATE TABLE IF NOT EXISTS revoked (model_id TEXT PRIMARY KEY, reason TEXT NOT NULL)'
        )
        self.db.commit()
    def close(self):
        self.db.close()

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

class AuditError(RuntimeError):
    """Audit integrity or storage failure."""


class Audit:
    """Hash-chained local evidence with cooperative file locking."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

    @staticmethod
    def _unique_object(pairs):
        result = {}

        for key, value in pairs:
            if key in result:
                raise AuditError(
                    "duplicate audit field"
                )
            result[key] = value

        return result

    @classmethod
    def _verified_head(cls, file, visit=None):
        previous = "0" * 64
        file.seek(0)

        for line in file:
            if not line.endswith(b"\n"):
                raise AuditError(
                    "incomplete audit record"
                )

            record = json.loads(
                line.decode("utf-8"),
                object_pairs_hook=cls._unique_object
            )

            if not isinstance(record, dict):
                raise AuditError(
                    "invalid audit record"
                )

            if set(record) != {
                "ts", "prev", "event", "hash"
            }:
                raise AuditError(
                    "invalid audit fields"
                )

            if (
                type(record["ts"]) is not int
                or not isinstance(record["event"], dict)
            ):
                raise AuditError(
                    "invalid audit record types"
                )

            stored_hash = record.pop("hash")

            if (
                not isinstance(stored_hash, str)
                or len(stored_hash) != 64
                or record["prev"] != previous
            ):
                raise AuditError(
                    "invalid audit chain"
                )

            expected_hash = hashlib.sha256(
                canonical(record)
            ).hexdigest()

            if not hmac.compare_digest(
                expected_hash,
                stored_hash
            ):
                raise AuditError(
                    "audit hash mismatch"
                )

            if visit is not None:
                visit(record["event"])

            previous = stored_hash

        return previous

    def append(self, event: dict) -> str:
        import fcntl

        if not isinstance(event, dict):
            raise AuditError(
                "audit event must be an object"
            )

        try:
            with self.path.open("a+b") as file:
                fcntl.flock(
                    file.fileno(),
                    fcntl.LOCK_EX
                )

                previous = self._verified_head(file)

                record = {
                    "ts": int(time.time()),
                    "prev": previous,
                    "event": event
                }

                record["hash"] = hashlib.sha256(
                    canonical(record)
                ).hexdigest()

                data = canonical(record) + b"\n"

                file.seek(0, os.SEEK_END)
                file.write(data)
                file.flush()
                os.fsync(file.fileno())

                return record["hash"]

        except AuditError:
            raise

        except Exception as exc:
            raise AuditError(
                "audit append failed"
            ) from exc

    def verify(self) -> bool:
        import fcntl

        try:
            with self.path.open("rb") as file:
                fcntl.flock(
                    file.fileno(),
                    fcntl.LOCK_SH
                )

                self._verified_head(file)

                return True

        except FileNotFoundError:
            return True

        except Exception:
            return False


    def reconcile_executions(self) -> dict:
        """Inspect execution lifecycle evidence without modifying it.

        Unmatched intents may represent active or interrupted
        executions. This method does not determine their outcome.
        """
        import fcntl

        intents = {}
        results = set()
        matched_results = set()
        issues = []

        identity_fields = (
            "agent_id",
            "model_id",
            "model_digest",
            "action",
            "resource",
            "workflow",
            "session_id",
            "supervisor",
        )

        def issue(code, execution_id=None):
            issues.append({
                "code": code,
                "execution_id": execution_id,
            })

        def validate_metadata(event, execution_id, denied=False):
            if any(field not in event for field in identity_fields):
                issue("missing_execution_metadata", execution_id)
                return False

            for field in identity_fields:
                value = event[field]

                if field == "supervisor":
                    valid = isinstance(value, dict) or (
                        denied and value is None
                    )
                elif field in ("workflow", "session_id") and denied:
                    valid = value is None or isinstance(value, str)
                else:
                    valid = isinstance(value, str)

                    if valid and not denied:
                        valid = bool(value.strip())

                if not valid:
                    issue("invalid_execution_metadata", execution_id)
                    return False

            return True

        def validate_result(event, execution_id):
            allowed = event.get("allowed")
            executed = event.get("executed")
            outcome = event.get("outcome")

            if type(allowed) is not bool or type(executed) is not bool:
                issue("invalid_result_boolean", execution_id)
                return False

            if allowed != (execution_id is not None):
                issue("invalid_result_authorization", execution_id)
                return False

            if outcome not in (
                "success",
                "security_violation",
                "operational_failure",
            ):
                issue("invalid_result_outcome", execution_id)
                return False

            if (
                executed != (outcome == "success")
                or (executed and not allowed)
            ):
                issue("inconsistent_result_outcome", execution_id)
                return False

            if not isinstance(event.get("reason"), str):
                issue("invalid_result_reason", execution_id)
                return False

            if type(event.get("quarantined")) is not bool:
                issue("invalid_result_quarantine", execution_id)
                return False

            return True

        def visit(event):
            kind = event.get("event")

            if kind not in (
                "execution_intent",
                "execution_result",
            ):
                return

            execution_id = event.get("execution_id")

            # Denied results require validation even without an intent.
            if (
                kind == "execution_result"
                and "execution_id" in event
                and execution_id is None
            ):
                validate_metadata(event, execution_id, denied=True)
                validate_result(event, execution_id)
                return

            if (
                not isinstance(execution_id, str)
                or len(execution_id) != 32
                or any(
                    char not in "0123456789abcdef"
                    for char in execution_id
                )
            ):
                issue("invalid_execution_id")
                return

            if any(
                field not in event
                for field in identity_fields
            ):
                issue(
                    "missing_execution_metadata",
                    execution_id,
                )
                return

            metadata = {
                field: event[field]
                for field in identity_fields
            }

            if kind == "execution_intent":
                if not validate_metadata(event, execution_id):
                    return

                if execution_id in intents:
                    issue(
                        "duplicate_intent",
                        execution_id,
                    )
                    return

                intents[execution_id] = metadata
                return

            if execution_id in results:
                issue(
                    "duplicate_result",
                    execution_id,
                )
                return

            results.add(execution_id)

            if execution_id not in intents:
                issue(
                    "orphaned_result",
                    execution_id,
                )
                return

            if canonical(metadata) != canonical(
                intents[execution_id]
            ):
                issue(
                    "metadata_mismatch",
                    execution_id,
                )
                return

            if not validate_metadata(event, execution_id):
                return

            if not validate_result(event, execution_id):
                return

            matched_results.add(execution_id)

        try:
            with self.path.open("rb") as file:
                fcntl.flock(
                    file.fileno(),
                    fcntl.LOCK_SH,
                )

                self._verified_head(file, visit=visit)

        except Exception:
            # Never expose partially verified evidence.
            return {
                "integrity_verified": False,
                "complete": False,
                "unmatched_intents": [],
                "issues": [{
                    "code": "audit_unavailable",
                    "execution_id": None,
                }],
            }

        unmatched = sorted(
            set(intents) - matched_results
        )

        return {
            "integrity_verified": True,
            "complete": not unmatched and not issues,
            "unmatched_intents": unmatched,
            "issues": issues,
        }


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
