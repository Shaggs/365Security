import smtplib
from email.message import EmailMessage
from app.core.config import settings


def _config(db=None):
    if db is not None:
        from app.admin.settings_service import smtp_config
        return smtp_config(db)
    return {
        "host": settings.smtp_host,
        "port": settings.smtp_port,
        "username": settings.smtp_username,
        "password": settings.smtp_password,
        "from_addr": settings.smtp_from,
        "starttls": True,
    }


def _send(msg: EmailMessage, db=None):
    cfg = _config(db)
    if not cfg["host"]:
        raise RuntimeError("SMTP host is not configured")
    if not cfg["from_addr"]:
        raise RuntimeError("SMTP From address is not configured")

    with smtplib.SMTP(cfg["host"], cfg["port"], timeout=20) as smtp:
        if cfg["starttls"]:
            smtp.starttls()
        if cfg["username"]:
            smtp.login(cfg["username"], cfg["password"])
        smtp.send_message(msg)


def send_pdf(to_addr: str, subject: str, body: str, filename: str, pdf: bytes, db=None):
    cfg = _config(db)
    msg = EmailMessage()
    msg["From"] = cfg["from_addr"]
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg.set_content(body)
    msg.add_attachment(pdf, maintype="application", subtype="pdf", filename=filename)
    _send(msg, db=db)


def send_test_email(to_addr: str, db=None):
    cfg = _config(db)
    msg = EmailMessage()
    msg["From"] = cfg["from_addr"]
    msg["To"] = to_addr
    msg["Subject"] = "M365 Security Advisor SMTP test"
    msg.set_content(
        "SMTP configuration test successful.\n\n"
        "This message was sent by M365 Security Advisor."
    )
    _send(msg, db=db)
