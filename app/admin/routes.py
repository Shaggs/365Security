from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.admin.settings_service import set_value, smtp_status
from app.audit.service import record
from app.auth.passwords import hash_password
from app.auth.service import revoke_session
from app.core.config import settings
from app.core.db import get_db
from app.core.models import Tenant
from app.core.security_models import AppSession, AuditEvent, User
from app.services.emailer import send_test_email

router = APIRouter(prefix="/admin")
ROLES = {"ADMIN", "TECHNICIAN", "READ_ONLY"}


def admin(request):
    if request.state.user.role != "ADMIN":
        raise HTTPException(403, "Administrator role required")


def audit_config(db, request, action, target_type, target_id=None, before=None, requested=None, resulting=None, error=None, status="SUCCESS"):
    record(
        db,
        action=action,
        status=status,
        actor_user_id=request.state.user.id,
        target_type=target_type,
        target_id=target_id,
        before=before,
        requested=requested,
        resulting=resulting,
        error=error,
        ip_address=request.state.client_ip,
        user_agent=request.headers.get("user-agent"),
    )


@router.get("", response_class=HTMLResponse)
def admin_home(request: Request, db: Session = Depends(get_db)):
    admin(request)
    active_sessions = db.query(AppSession).filter(AppSession.revoked_at.is_(None)).count()
    users = db.query(User).count()
    tenants = db.query(Tenant).count()
    smtp = smtp_status(db)
    return request.app.state.templates.TemplateResponse(
        "admin_dashboard.html",
        {
            "request": request,
            "users_count": users,
            "active_sessions": active_sessions,
            "tenant_count": tenants,
            "smtp": smtp,
            "graph_writes_enabled": settings.graph_writes_enabled,
            "app_env": settings.app_env,
        },
    )


@router.get("/users", response_class=HTMLResponse)
def users_page(request: Request, db: Session = Depends(get_db)):
    admin(request)
    users = db.query(User).order_by(User.display_name).all()
    return request.app.state.templates.TemplateResponse(
        "admin_users.html",
        {"request": request, "users": users},
    )


@router.post("/users")
def create_user(
    request: Request,
    email: str = Form(...),
    display_name: str = Form(...),
    role: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    admin(request)
    email = email.strip().lower()
    if role not in ROLES:
        raise HTTPException(400, "Invalid role")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(409, "User already exists")

    user = User(
        email=email,
        display_name=display_name.strip(),
        role=role,
        password_hash=hash_password(password),
        must_change_password=True,
    )
    db.add(user)
    db.flush()
    audit_config(
        db,
        request,
        "CONFIG_USER_CREATE",
        "USER",
        user.id,
        requested={
            "email": email,
            "display_name": display_name,
            "role": role,
            "enabled": True,
            "must_change_password": True,
        },
    )
    db.commit()
    return RedirectResponse("/admin/users", 303)


@router.post("/users/{user_id}/enabled")
def set_enabled(
    user_id: int,
    request: Request,
    enabled: bool = Form(...),
    db: Session = Depends(get_db),
):
    admin(request)
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404)
    if user.id == request.state.user.id and not enabled:
        raise HTTPException(400, "You cannot disable your own account")

    before = {"enabled": user.enabled}
    user.enabled = enabled
    if not enabled:
        for session in db.query(AppSession).filter(
            AppSession.user_id == user.id,
            AppSession.revoked_at.is_(None),
        ):
            revoke_session(session)

    audit_config(
        db,
        request,
        "CONFIG_USER_ENABLED",
        "USER",
        user.id,
        before=before,
        requested={"enabled": enabled},
        resulting={"enabled": enabled},
    )
    db.commit()
    return RedirectResponse("/admin/users", 303)


@router.post("/users/{user_id}/password")
def reset_password(
    user_id: int,
    request: Request,
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    admin(request)
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404)

    user.password_hash = hash_password(password)
    user.must_change_password = True
    for session in db.query(AppSession).filter(
        AppSession.user_id == user.id,
        AppSession.revoked_at.is_(None),
    ):
        revoke_session(session)

    audit_config(
        db,
        request,
        "CONFIG_USER_PASSWORD_RESET",
        "USER",
        user.id,
        requested={"password": "[REDACTED]"},
        resulting={"sessions_revoked": True, "must_change_password": True},
    )
    db.commit()
    return RedirectResponse("/admin/users", 303)


@router.get("/smtp", response_class=HTMLResponse)
def smtp_page(request: Request, db: Session = Depends(get_db)):
    admin(request)
    return request.app.state.templates.TemplateResponse(
        "admin_smtp.html",
        {"request": request, "smtp": smtp_status(db), "message": None, "error": None},
    )


@router.post("/smtp", response_class=HTMLResponse)
def smtp_save(
    request: Request,
    host: str = Form(...),
    port: int = Form(...),
    username: str = Form(""),
    password: str = Form(""),
    from_addr: str = Form(...),
    starttls: bool = Form(False),
    db: Session = Depends(get_db),
):
    admin(request)
    before = smtp_status(db)

    set_value(db, "smtp_host", host.strip(), request.state.user.id)
    set_value(db, "smtp_port", port, request.state.user.id)
    set_value(db, "smtp_username", username.strip(), request.state.user.id)
    set_value(db, "smtp_from", from_addr.strip(), request.state.user.id)
    set_value(db, "smtp_starttls", str(bool(starttls)).lower(), request.state.user.id)

    # Blank password means preserve the existing password.
    if password:
        set_value(db, "smtp_password", password, request.state.user.id, secret=True)

    after = smtp_status(db)
    audit_config(
        db,
        request,
        "CONFIG_SMTP_UPDATE",
        "SMTP",
        "default",
        before=before,
        requested={
            "host": host,
            "port": port,
            "username": username,
            "password": "[REDACTED]" if password else "[UNCHANGED]",
            "from_addr": from_addr,
            "starttls": bool(starttls),
        },
        resulting=after,
    )
    db.commit()

    return request.app.state.templates.TemplateResponse(
        "admin_smtp.html",
        {"request": request, "smtp": after, "message": "SMTP settings saved.", "error": None},
    )


@router.post("/smtp/test", response_class=HTMLResponse)
def smtp_test(
    request: Request,
    to_addr: str = Form(...),
    db: Session = Depends(get_db),
):
    admin(request)
    try:
        send_test_email(to_addr.strip(), db=db)
        audit_config(
            db,
            request,
            "CONFIG_SMTP_TEST",
            "SMTP",
            "default",
            requested={"to": to_addr},
            resulting={"sent": True},
        )
        db.commit()
        message, error = f"Test email sent to {to_addr}.", None
    except Exception as exc:
        audit_config(
            db,
            request,
            "CONFIG_SMTP_TEST",
            "SMTP",
            "default",
            requested={"to": to_addr},
            error=exc,
            status="FAILED",
        )
        db.commit()
        message, error = None, str(exc)

    return request.app.state.templates.TemplateResponse(
        "admin_smtp.html",
        {"request": request, "smtp": smtp_status(db), "message": message, "error": error},
        status_code=200 if error is None else 502,
    )


@router.get("/sessions", response_class=HTMLResponse)
def sessions_page(request: Request, db: Session = Depends(get_db)):
    admin(request)
    rows = db.query(AppSession).order_by(AppSession.last_seen_at.desc()).limit(500).all()
    return request.app.state.templates.TemplateResponse(
        "admin_sessions.html",
        {"request": request, "sessions": rows},
    )


@router.post("/sessions/{session_id}/revoke")
def revoke_app_session(
    session_id: int,
    request: Request,
    db: Session = Depends(get_db),
):
    admin(request)
    row = db.get(AppSession, session_id)
    if not row:
        raise HTTPException(404)
    if row.id == request.state.app_session_id:
        raise HTTPException(400, "Use Logout to revoke your current session")
    revoke_session(row)
    audit_config(
        db,
        request,
        "CONFIG_SESSION_REVOKE",
        "SESSION",
        row.id,
        resulting={"revoked": True, "user_id": row.user_id},
    )
    db.commit()
    return RedirectResponse("/admin/sessions", 303)


@router.get("/system", response_class=HTMLResponse)
def system_page(request: Request, db: Session = Depends(get_db)):
    admin(request)
    db.execute(text("SELECT 1"))
    db_ok = True
    return request.app.state.templates.TemplateResponse(
        "admin_system.html",
        {
            "request": request,
            "database_ok": db_ok,
            "graph_writes_enabled": settings.graph_writes_enabled,
            "app_env": settings.app_env,
            "smtp": smtp_status(db),
            "session_hours": settings.session_hours,
            "trust_proxy_headers": settings.trust_proxy_headers,
        },
    )


@router.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request, action: str = "", status: str = "", tenant_id: int | None = None,
               actor_id: int | None = None, db: Session = Depends(get_db)):
    admin(request)
    q = db.query(AuditEvent)
    if action: q = q.filter(AuditEvent.action.ilike(f"%{action.strip()}%"))
    if status: q = q.filter(AuditEvent.status == status)
    if tenant_id: q = q.filter(AuditEvent.tenant_id_fk == tenant_id)
    if actor_id: q = q.filter(AuditEvent.actor_user_id == actor_id)
    rows = q.order_by(AuditEvent.created_at.desc()).limit(500).all()
    users = db.query(User).order_by(User.display_name).all()
    tenants = db.query(Tenant).order_by(Tenant.display_name).all()
    return request.app.state.templates.TemplateResponse(
        "audit.html",
        {"request": request, "events": rows, "users": users, "tenants": tenants,
         "user_map": {u.id:u for u in users}, "tenant_map": {t.id:t for t in tenants},
         "filters": {"action": action, "status": status, "tenant_id": tenant_id, "actor_id": actor_id}},
    )
