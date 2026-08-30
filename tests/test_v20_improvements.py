from types import SimpleNamespace
from app.services.improvement_actions import build_view, row_for
from app.services.recommendations import classify

def finding(**kw):
    d=dict(id=1,control_id="control",title="Require MFA",category="Identity",
           current_score=0.0,max_score=10.0,possible_gain=10.0,priority="QUICK WIN",
           cost_band="",effort="LOW",user_impact="MEDIUM",risk="HIGH",
           automatable=True,remediation_key="ca_require_mfa",rationale="r",
           implementation="i",license_note="Entra ID P1",
           raw={"_catalogStatus":"OUTSTANDING","service":"Azure AD","title":"Require multi-factor authentication for all users"})
    d.update(kw); return SimpleNamespace(**d)

def test_mfa_classifier_has_safe_handler_and_no_cost_language():
    row=classify({"title":"Require multi-factor authentication for all users","maxScore":10})
    assert row["automatable"] is True
    assert row["remediation_key"]=="ca_require_mfa"
    assert "$" not in row["license_note"]

def test_not_scored_is_visible_without_invented_gain():
    r=row_for(finding(raw={"_catalogStatus":"NOT_SCORED"},possible_gain=0.0,
                      automatable=False,remediation_key=""))
    assert r["status"]=="NOT_SCORED" and r["gain"]==0.0 and not r["safe_automation"]

def test_summary_reports_safe_automation():
    scan=SimpleNamespace(percent=40.0,secure_score=40.0,max_score=100.0)
    rows,cats,summary=build_view(scan,[finding()])
    assert summary["catalogue"]==1 and summary["safe_count"]==1 and summary["safe_gain"]==10.0
    assert cats==["Identity"]

def test_improvement_template_uses_licence_not_cost():
    text=open("app/templates/improvements.html").read()
    assert ">Cost<" not in text
    assert "Licence / prerequisite" in text
