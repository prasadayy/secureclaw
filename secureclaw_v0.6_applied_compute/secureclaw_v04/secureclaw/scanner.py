"""Offline integrity and anomaly scanner; anomaly signals are NOT proof of compromise."""
import json, math, statistics
from pathlib import Path
from .core import digest

def compare_artifacts(baseline:Path,candidate:Path)->dict:
    if not baseline.is_file() or not candidate.is_file():raise FileNotFoundError('missing checkpoint')
    a,b=digest(baseline),digest(candidate)
    return {'baseline_sha256':a,'candidate_sha256':b,'identical':a==b,'suspicious':a!=b}

def compare_tensors(baseline:Path,candidate:Path,threshold:float=8.0)->dict:
    """Optional torch support for trusted local .safetensors files only. No pickle loading."""
    from safetensors import safe_open
    import torch
    changed=[]
    with safe_open(str(baseline),framework='pt',device='cpu') as a, safe_open(str(candidate),framework='pt',device='cpu') as b:
        if set(a.keys())!=set(b.keys()):return {'suspicious':True,'reason':'tensor key mismatch'}
        for key in a.keys():
            x=a.get_tensor(key);y=b.get_tensor(key)
            if x.shape!=y.shape:return {'suspicious':True,'reason':'tensor shape mismatch','tensor':key}
            if not torch.equal(x,y):
                d=(x.float()-y.float()).abs()
                changed.append({'tensor':key,'changed_elements':int(torch.count_nonzero(d).item()),'max_abs_delta':float(d.max().item())})
    return {'suspicious':bool(changed),'changes':changed[:100],'truncated':len(changed)>100}
