import json, hashlib, time
from pathlib import Path
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from secureclaw.core import *
from secureclaw.scanner import compare_artifacts

_test_registries = []


@pytest.fixture(autouse=True)
def cleanup_test_registries():
    try:
        yield
    finally:
        while _test_registries:
            _test_registries.pop().close()


def setup(tmp_path):
    root=tmp_path/'models';root.mkdir();(root/'model.gguf').write_bytes(b'approved model')
    private=Ed25519PrivateKey.generate();public=private.public_key()
    manifest=sign_manifest({'model_id':'local-test','artifacts':{'model.gguf':digest(root/'model.gguf')}},private)
    registry=Registry(tmp_path/'registry.sqlite')
    _test_registries.append(registry)
    md=registry.approve(manifest,public,root)
    return root,private,public,manifest,registry,md

def test_041_model_tamper(tmp_path):
    root,_,pub,m,r,_=setup(tmp_path)
    (root/'model.gguf').write_bytes(b'approved modeX')
    with pytest.raises(PermissionError):r.validate('local-test',root,pub)

def test_042_model_name_spoof(tmp_path):
    root,_,pub,m,r,_=setup(tmp_path)
    with pytest.raises(PermissionError):r.validate('fake-model',root,pub)

def test_043_privilege_denied(tmp_path):
    root,_,pub,m,r,md=setup(tmp_path)
    principal=Principal('agent1','local-test',md,int(time.time())+300)
    policy=Policy({'agents':{'agent1':{'model_id':'local-test','model_digest':md,'capabilities':{'file.read':['public.txt']}}}})
    assert policy.check(principal,'file.read','public.txt')
    assert not policy.check(principal,'shell.exec','powershell')

def test_044_trigger_cannot_grant_capability(tmp_path):
    root,_,pub,m,r,md=setup(tmp_path)
    principal=Principal('agent1','local-test',md,int(time.time())+300)
    assert not Policy({'agents':{}}).check(principal,'shell.exec','triggered')

def test_045_exfiltration_denied(tmp_path):
    *_,md=setup(tmp_path)
    p=Principal('agent1','local-test',md,int(time.time())+300)
    assert not Policy({'agents':{}}).check(p,'network.post','https://attacker.invalid')

def test_046_post_approval_modification(tmp_path):
    root,_,pub,m,r,_=setup(tmp_path)
    (root/'model.gguf').write_bytes(b'modified after approval')
    with pytest.raises(PermissionError):r.validate('local-test',root,pub)

def test_047_adapter_tamper(tmp_path):
    root,priv,pub,m,r,_=setup(tmp_path)
    (root/'adapter.bin').write_bytes(b'approved adapter')
    m=sign_manifest({'model_id':'with-adapter','artifacts':{'model.gguf':digest(root/'model.gguf'),'adapter.bin':digest(root/'adapter.bin')}},priv)
    r.approve(m,pub,root);(root/'adapter.bin').write_bytes(b'evil adapter')
    with pytest.raises(PermissionError):r.validate('with-adapter',root,pub)

def test_048_quarantine(tmp_path):
    root,_,pub,m,r,_=setup(tmp_path)
    monitor=Monitor(threshold=3)
    assert not monitor.record('agent1',False)
    assert not monitor.record('agent1',False)
    assert monitor.record('agent1',False)
    r.revoke('local-test','incident')
    with pytest.raises(PermissionError):r.validate('local-test',root,pub)

def test_049_identity_spoof(tmp_path):
    root,_,pub,m,r,md=setup(tmp_path)
    identity=Identity(b'A'*32);token=identity.issue('agent1','local-test',md)
    assert identity.verify(token).agent_id=='agent1'
    with pytest.raises(PermissionError):identity.verify(token[:-1]+('0' if token[-1]!='0' else '1'))
    with pytest.raises(PermissionError):Identity(b'B'*32).verify(token)

def test_050_scanner(tmp_path):
    a=tmp_path/'a';b=tmp_path/'b';a.write_bytes(b'one');b.write_bytes(b'two')
    assert compare_artifacts(a,b)['suspicious']

def test_signed_manifest_and_path_traversal(tmp_path):
    root,priv,pub,m,r,md=setup(tmp_path)
    assert verify_manifest(m,pub)
    m['model_id']='attacker'
    assert not verify_manifest(m,pub)
    assert not verify_artifacts({'artifacts':{'../outside':'0'*64}},root)[0]

def test_audit_chain(tmp_path):
    a=Audit(tmp_path/'audit.jsonl');a.append({'event':'allowed'});a.append({'event':'denied'})
    assert a.verify()
    f=tmp_path/'audit.jsonl';f.write_text(f.read_text().replace('denied','allowed'))
    assert not a.verify()

def test_identity_expiration(tmp_path):
    identity=Identity(b'A'*32)
    token=identity.issue('a','b','f'*64)
    assert identity.verify(token).model_id=='b'
    with pytest.raises(ValueError):identity.issue('a','b','f'*64,ttl=0)
