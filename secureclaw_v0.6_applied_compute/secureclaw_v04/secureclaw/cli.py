import argparse, json, os, secrets, hashlib
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from .core import Registry,Identity,sign_manifest,verify_artifacts,digest,canonical,Audit

def main():
    parser=argparse.ArgumentParser(prog='secureclaw')
    parser.add_argument('--home',default=os.environ.get('SECURECLAW_HOME','.secureclaw'))
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('init')
    m=sub.add_parser('manifest');m.add_argument('model_id');m.add_argument('files',nargs='+')
    a=sub.add_parser('approve');a.add_argument('manifest')
    i=sub.add_parser('issue');i.add_argument('agent_id');i.add_argument('model_id');i.add_argument('--ttl',type=int,default=300)
    r=sub.add_parser('revoke');r.add_argument('model_id');r.add_argument('--reason',default='security incident')
    c=sub.add_parser('compare');c.add_argument('baseline');c.add_argument('candidate')
    sub.add_parser('audit-verify')
    sub.add_parser('serve')
    args=parser.parse_args();home=Path(args.home).resolve()
    if args.command=='init':
        home.mkdir(mode=0o700,parents=True,exist_ok=True)
        (home/'models').mkdir(exist_ok=True)
        if not (home/'signer.key').exists():
            private=Ed25519PrivateKey.generate()
            (home/'signer.key').write_bytes(private.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption()))
            (home/'signer.pub').write_bytes(private.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
        if not (home/'identity.key').exists():(home/'identity.key').write_text(secrets.token_hex(32))
        if not (home/'policy.json').exists():(home/'policy.json').write_text(json.dumps({'agents':{}},indent=2))
        for name in ('signer.key','identity.key','policy.json'):
            try:(home/name).chmod(0o600)
            except OSError:pass
        print('Initialized',home);return
    private=Ed25519PrivateKey.from_private_bytes((home/'signer.key').read_bytes())
    public=Ed25519PublicKey.from_public_bytes((home/'signer.pub').read_bytes())
    registry=Registry(home/'registry.sqlite')
    if args.command=='manifest':
        artifacts={}
        root=(home/'models').resolve()
        for f in args.files:
            path=(root/f).resolve()
            if not path.is_relative_to(root) or not path.is_file() or path.is_symlink():parser.error('file must be inside models directory')
            artifacts[f]=digest(path)
        manifest=sign_manifest({'model_id':args.model_id,'artifacts':artifacts,'format_version':1},private)
        output=home/(args.model_id.replace('/','_')+'.manifest.json')
        output.write_text(json.dumps(manifest,indent=2));print(output);return
    if args.command=='approve':
        manifest=json.loads(Path(args.manifest).read_text())
        print('Approved manifest digest:',registry.approve(manifest,public,home/'models'));return
    if args.command=='issue':
        manifest=registry.validate(args.model_id,home/'models',public)
        md=hashlib.sha256(canonical(manifest)).hexdigest()
        print('Model manifest digest:',md)
        print('TOKEN:',Identity(bytes.fromhex((home/'identity.key').read_text().strip())).issue(args.agent_id,args.model_id,md,args.ttl));return
    if args.command=='revoke':registry.revoke(args.model_id,args.reason);print('Revoked');return
    if args.command=='compare':
        from .scanner import compare_artifacts
        print(json.dumps(compare_artifacts(Path(args.baseline),Path(args.candidate)),indent=2));return
    if args.command=='audit-verify':print('PASS' if Audit(home/'audit.jsonl').verify() else 'FAIL');return
    if args.command=='serve':
        import uvicorn
        from .service import create_app
        uvicorn.run(create_app(home),host='127.0.0.1',port=8787);return
if __name__=='__main__':main()
