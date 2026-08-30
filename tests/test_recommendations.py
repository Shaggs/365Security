from app.services.recommendations import classify

def test_generic_all_user_mfa_is_quick_win():
    r=classify({"title":"Require multifactor authentication for all users"})
    assert r["priority"]=="QUICK WIN"
    assert r["automatable"] is True
    assert r["remediation_key"]=="ca_require_mfa"

def test_admin_specific_mfa_is_not_mapped_to_generic_handler():
    r=classify({"title":"Require multifactor authentication for admins"})
    assert r["remediation_key"]!="ca_require_mfa"

def test_unknown_is_reviewed():
    r=classify({"title":"Some uncommon control"})
    assert r["priority"]=="RECOMMENDED" and r["automatable"] is False
