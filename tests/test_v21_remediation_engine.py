
from types import SimpleNamespace
from app.services.remediation_registry import route_control
from app.services.remediation_engine import plan_for_finding

def finding(title,raw=None,gain=1.0):
    return SimpleNamespace(id=1,control_id="test-control",title=title,category="Identity",current_score=0.0,max_score=10.0,
        possible_gain=gain,implementation="Do the Microsoft remediation.",license_note="Review licence.",
        raw=raw or {"title":title,"_catalogStatus":"OUTSTANDING"})

def test_every_control_gets_route():
    r=route_control({"title":"Some future Microsoft recommendation","service":"Unknown"})
    assert r.mode in {"AUTO","CONFIRM","CONFIGURE","GUIDED","MANUAL","COMPLETE"} and r.provider

def test_laps_is_real_safe_handler():
    r=route_control({"title":"Protect and manage local admin passwords with Microsoft LAPS"})
    assert r.mode=="AUTO" and r.handler=="entra_laps_enable" and r.safe_for_fix_all

def test_clear_text_is_guided_not_fake_auto():
    r=route_control({"title":"Stop clear text credentials exposure"})
    assert r.mode=="GUIDED" and r.provider=="DEFENDER_IDENTITY" and not r.handler

def test_stale_service_accounts_not_blindly_disabled():
    r=route_control({"title":"Remove stale service accounts"})
    assert r.mode=="GUIDED" and not r.handler

def test_user_consent_is_executable():
    r=route_control({"title":"Ensure user consent to apps accessing company data on their behalf is not allowed"})
    assert r.mode=="AUTO" and r.handler=="entra_disable_user_consent"

def test_specialised_admin_mfa_not_generic_handler():
    r=route_control({"title":"Ensure 'Phishing-resistant MFA strength' is required for Administrators"})
    assert r.handler!="ca_require_mfa"

def test_plan_exposes_route_and_gain():
    p=plan_for_finding(finding("Protect and manage local admin passwords with Microsoft LAPS"))
    assert p["mode"]=="AUTO" and p["provider"]=="GRAPH" and p["gain"]==1.0

def test_ui_has_single_real_fix_all():
    text=open("app/templates/improvements.html").read()
    assert "FIX ALL SAFE ITEMS" in text and "Create report-only fix" not in text and "Projected after safe fixes" in text
