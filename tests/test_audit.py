from app.audit.service import redact

def test_audit_redacts_credentials_recursively():
    value={"access_token":"secret","nested":{"password":"secret"},"safe":"ok"}
    assert redact(value)=={"access_token":"[REDACTED]","nested":{"password":"[REDACTED]"},"safe":"ok"}
