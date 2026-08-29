from app.services.recommendations import classify

def test_mfa_is_quick_win():
    r=classify({"title":"Require multifactor authentication for admins"})
    assert r["priority"]=="QUICK WIN" and r["automatable"] is True

def test_unknown_is_reviewed():
    r=classify({"title":"Some uncommon control"})
    assert r["priority"]=="RECOMMENDED" and r["automatable"] is False
