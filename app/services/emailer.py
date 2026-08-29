import smtplib
from email.message import EmailMessage
from app.core.config import settings

def send_pdf(to_addr: str, subject: str, body: str, filename: str, pdf: bytes):
    if not settings.smtp_host: raise RuntimeError("SMTP_HOST is not configured")
    msg = EmailMessage(); msg["From"] = settings.smtp_from; msg["To"] = to_addr; msg["Subject"] = subject; msg.set_content(body)
    msg.add_attachment(pdf, maintype="application", subtype="pdf", filename=filename)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as s:
        s.starttls()
        if settings.smtp_username: s.login(settings.smtp_username, settings.smtp_password)
        s.send_message(msg)
