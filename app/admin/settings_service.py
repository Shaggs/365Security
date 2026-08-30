from sqlalchemy.orm import Session
from app.core.config import settings
from app.core.crypto import decrypt, encrypt
from app.core.security_models import AppSetting


SMTP_KEYS = {
    "smtp_host",
    "smtp_port",
    "smtp_username",
    "smtp_password",
    "smtp_from",
    "smtp_starttls",
}
SECRET_KEYS = {"smtp_password"}


def _row(db: Session, key: str):
    return db.get(AppSetting, key)


def get_value(db: Session, key: str, default=""):
    row = _row(db, key)
    if row is None:
        return default
    if row.encrypted and row.value:
        return decrypt(row.value)
    return row.value


def set_value(db: Session, key: str, value, actor_user_id: int | None = None, secret: bool = False):
    text = "" if value is None else str(value)
    stored = encrypt(text) if secret and text else text
    row = _row(db, key)
    if row is None:
        row = AppSetting(key=key)
        db.add(row)
    row.value = stored
    row.encrypted = bool(secret)
    row.updated_by_user_id = actor_user_id
    return row


def smtp_config(db: Session):
    port_raw = get_value(db, "smtp_port", str(settings.smtp_port))
    tls_raw = get_value(db, "smtp_starttls", "true")
    return {
        "host": get_value(db, "smtp_host", settings.smtp_host),
        "port": int(port_raw or 587),
        "username": get_value(db, "smtp_username", settings.smtp_username),
        "password": get_value(db, "smtp_password", settings.smtp_password),
        "from_addr": get_value(db, "smtp_from", settings.smtp_from),
        "starttls": str(tls_raw).strip().lower() in {"1", "true", "yes", "on"},
    }


def smtp_status(db: Session):
    cfg = smtp_config(db)
    return {
        "configured": bool(cfg["host"] and cfg["from_addr"]),
        "host": cfg["host"],
        "port": cfg["port"],
        "username": cfg["username"],
        "from_addr": cfg["from_addr"],
        "starttls": cfg["starttls"],
        "password_set": bool(cfg["password"]),
    }
