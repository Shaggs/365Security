import hashlib, secrets
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session
from app.auth.passwords import verify_password
from app.core.security_models import AppSession, LoginAttempt, User

SESSION_COOKIE = "msa_session"
MAX_FAILURES = 5
LOCK_MINUTES = 15

def utcnow(): return datetime.now(timezone.utc)
def as_utc(value):
    return value.replace(tzinfo=timezone.utc) if value and value.tzinfo is None else value
def token_hash(token: str) -> str: return hashlib.sha256(token.encode()).hexdigest()

def authenticate(db: Session, email: str, password: str, ip=None, user_agent=None):
    normalized = email.strip().lower()
    user = db.query(User).filter(User.email == normalized).first()
    reason = "INVALID_CREDENTIALS"
    ok = False
    if user and not user.enabled: reason = "DISABLED"
    elif user and user.locked_until and as_utc(user.locked_until) > utcnow(): reason = "LOCKED"
    elif user and verify_password(password, user.password_hash):
        ok = True; reason = "SUCCESS"; user.failed_login_count = 0; user.locked_until = None; user.last_login_at = utcnow()
    elif user:
        user.failed_login_count += 1
        if user.failed_login_count >= MAX_FAILURES:
            user.locked_until = utcnow() + timedelta(minutes=LOCK_MINUTES); reason = "LOCKED"
    db.add(LoginAttempt(email=normalized, user_id=user.id if user else None, succeeded=ok,
                        reason=reason, ip_address=ip, user_agent=(user_agent or "")[:500] or None))
    return user if ok else None, reason

def create_session(db: Session, user: User, ip=None, user_agent=None, hours=12):
    raw = secrets.token_urlsafe(48)
    row = AppSession(user_id=user.id, token_hash=token_hash(raw), csrf_secret=secrets.token_urlsafe(32),
                     ip_address=ip, user_agent=(user_agent or "")[:500] or None,
                     expires_at=utcnow() + timedelta(hours=hours))
    db.add(row); db.flush()
    return raw, row

def load_session(db: Session, raw: str | None):
    if not raw: return None
    row = db.query(AppSession).filter(AppSession.token_hash == token_hash(raw)).first()
    if not row or row.revoked_at or as_utc(row.expires_at) <= utcnow() or not row.user.enabled: return None
    row.last_seen_at = utcnow()
    return row

def revoke_session(row: AppSession): row.revoked_at = utcnow()
