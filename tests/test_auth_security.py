from app.auth.passwords import hash_password, verify_password

def test_passwords_use_argon2_and_verify():
    encoded=hash_password("a-long-test-password-123")
    assert encoded.startswith("$argon2id$")
    assert verify_password("a-long-test-password-123",encoded)
    assert not verify_password("incorrect-password",encoded)

def test_short_password_is_rejected():
    try: hash_password("too-short")
    except ValueError: return
    assert False, "short password accepted"
