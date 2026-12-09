import json
import pytest
from secureclaw.reasoning import Investigator, ScopeError, correlate, propose_tests, export_report

def test_detection_and_evidence(tmp_path):
    (tmp_path/'sample.py').write_text('import subprocess\nsubprocess.run(["echo", "hi"])\n')
    findings=Investigator(tmp_path).inspect(['sample.py'])
    assert any(f.rule_id=='SC-054-A' for f in findings)
    assert findings[0].evidence.sha256 and findings[0].status=='needs-human-review'
    assert propose_tests(findings)[0].mode=='proposal-only'
    assert correlate(findings)['review_required']==len(findings)
    export_report(findings,tmp_path/'report.json')
    assert json.loads((tmp_path/'report.json').read_text())['summary']['total']==len(findings)

def test_path_traversal_blocked(tmp_path):
    (tmp_path/'inside').mkdir()
    (tmp_path/'outside').write_text('hello')
    with pytest.raises(ScopeError): Investigator(tmp_path/'inside').inspect(['../outside'])

def test_symlink_blocked(tmp_path):
    (tmp_path/'real').write_text('eval(x)')
    (tmp_path/'link').symlink_to(tmp_path/'real')
    with pytest.raises(ScopeError): Investigator(tmp_path).inspect(['link'])

def test_budget(tmp_path):
    (tmp_path/'a').write_text('hello')
    with pytest.raises(ScopeError): Investigator(tmp_path,max_files=0).inspect(['a'])

def test_no_secret_leak(tmp_path):
    secret='this-is-an-example-secret'
    (tmp_path/'a.py').write_text(f'password = "{secret}"')
    findings=Investigator(tmp_path).inspect(['a.py'])
    assert findings
    assert secret not in str(findings)
