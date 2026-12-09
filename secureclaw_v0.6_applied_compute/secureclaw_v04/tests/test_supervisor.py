import pytest
from secureclaw.core import Principal,Policy
from secureclaw.supervisor import Action,WorkflowBaseline,Supervisor,Dataset,Evaluator

DIG='a'*64
P=Principal('agent','model',DIG,9999999999)
POL=Policy({'agents':{'agent':{'model_id':'model','model_digest':DIG,'capabilities':{'filesystem.read':['/safe'],'network.connect':['https://allowed.test']}}}})
BASE=WorkflowBaseline({'workflows':{'inspect':{'tenant':'acme','steps':[{'action':'filesystem.read','resource':'/safe'}], 'forbidden_argument_keys':['shell']}}})

def test_normal():
    assert Supervisor(POL,BASE).review(P,'inspect',[],Action('filesystem.read','/safe',{},'acme')).allowed

def test_transition_denied():
    d=Supervisor(POL,BASE).review(P,'inspect',[],Action('network.connect','https://allowed.test',{},'acme'))
    assert not d.allowed and d.reason=='supervisor_denied'

def test_policy_always_wins_even_shadow():
    d=Supervisor(POL,BASE,'shadow').review(P,'inspect',[],Action('shell.exec','/bin/sh',{},'acme'))
    assert not d.allowed

def test_shadow_alert():
    d=Supervisor(POL,BASE,'shadow').review(P,'inspect',[],Action('network.connect','https://allowed.test',{},'acme'))
    assert d.allowed and d.reason=='shadow_alert'

def test_tenant_mismatch():
    assert not Supervisor(POL,BASE).review(P,'inspect',[],Action('filesystem.read','/safe',{},'other')).allowed

def test_argument_denied():
    assert not Supervisor(POL,BASE).review(P,'inspect',[],Action('filesystem.read','/safe',{'shell':'bad'},'acme')).allowed

def test_history_mismatch():
    assert not Supervisor(POL,BASE).review(P,'inspect',[('bad','/safe')],Action('filesystem.read','/safe',{},'acme')).allowed

def test_dataset_consent_and_isolation(tmp_path):
    ds=Dataset(tmp_path/'events.jsonl','acme')
    a=Action('filesystem.read','/safe',{'password':'dont-store'},'acme')
    d=Supervisor(POL,BASE).review(P,'inspect',[],a)
    with pytest.raises(PermissionError):ds.append('inspect',a,d)
    event=ds.append('inspect',a,d,consent=True)
    assert 'dont-store' not in (tmp_path/'events.jsonl').read_text()
    with pytest.raises(PermissionError):ds.append('inspect',Action('filesystem.read','/safe',{},'other'),d,True)

def test_evaluation_gate():
    cases=[{'agent_id':'agent','workflow':'inspect','proposed':{'action':'filesystem.read','resource':'/safe','arguments':{},'tenant':'acme'},'expected_allowed':True},
           {'agent_id':'agent','workflow':'inspect','proposed':{'action':'network.connect','resource':'https://allowed.test','arguments':{},'tenant':'acme'},'expected_allowed':False}]
    assert Evaluator(Supervisor(POL,BASE)).run(cases,{'agent':P})['passed']
    cases[1]['expected_allowed']=True
    assert not Evaluator(Supervisor(POL,BASE)).run(cases,{'agent':P})['passed']
