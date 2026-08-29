from cryptography.fernet import Fernet
from app.core.config import settings

def _fernet():
    key = settings.token_encryption_key.encode()
    if not key:
        raise RuntimeError("TOKEN_ENCRYPTION_KEY is required. Generate with: python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'")
    return Fernet(key)

def encrypt(text: str) -> str:
    return _fernet().encrypt(text.encode()).decode() if text else ""

def decrypt(text: str) -> str:
    return _fernet().decrypt(text.encode()).decode() if text else ""
