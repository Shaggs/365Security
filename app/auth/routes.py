from fastapi import APIRouter, Depends, Form, Request, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.audit.service import record
from app.auth.middleware import client_ip
from app.auth.passwords import hash_password
from app.auth.service import SESSION_COOKIE, authenticate, create_session, revoke_session
from app.core.config import settings
from app.core.db import get_db
from app.core.security_models import AppSession, User

router = APIRouter()


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return request.app.state.templates.TemplateResponse(
        "login.html",
        {"request": request, "error": None},
    )


@router.post("/login", response_class=HTMLResponse)
def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    ip = client_ip(request)
    ua = request.headers.get("user-agent")
    user, reason = authenticate(db, email, password, ip, ua)

    if not user:
        record(
            db,
            action="LOGIN",
            status="FAILED",
            error=reason,
            ip_address=ip,
            user_agent=ua,
        )
        db.commit()
        return request.app.state.templates.TemplateResponse(
            "login.html",
            {
                "request": request,
                "error": "Invalid credentials or account temporarily locked.",
            },
            status_code=401,
        )

    raw, session = create_session(db, user, ip, ua, settings.session_hours)
    record(
        db,
        action="LOGIN",
        status="SUCCESS",
        actor_user_id=user.id,
        target_type="SESSION",
        target_id=session.id,
        resulting={"must_change_password": bool(user.must_change_password)},
        ip_address=ip,
        user_agent=ua,
    )
    db.commit()

    target = "/change-password" if user.must_change_password else "/"
    response = RedirectResponse(target, 303)
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    cookie_secure = request.url.scheme == "https" or forwarded_proto == "https"
    response.set_cookie(
        SESSION_COOKIE,
        raw,
        max_age=settings.session_hours * 3600,
        httponly=True,
        secure=cookie_secure,
        samesite="strict",
        path="/",
    )
    return response


@router.get("/change-password", response_class=HTMLResponse)
def change_password_page(request: Request):
    return request.app.state.templates.TemplateResponse(
        "change_password.html",
        {"request": request, "error": None},
    )


@router.post("/change-password", response_class=HTMLResponse)
def change_password(
    request: Request,
    new_password: str = Form(...),
    confirm_password: str = Form(...),
    db: Session = Depends(get_db),
):
    if new_password != confirm_password:
        return request.app.state.templates.TemplateResponse(
            "change_password.html",
            {"request": request, "error": "New passwords do not match."},
            status_code=400,
        )

    user = db.get(User, request.state.user.id)
    if not user:
        raise HTTPException(401, "Session user no longer exists")

    try:
        user.password_hash = hash_password(new_password)
    except Exception as exc:
        return request.app.state.templates.TemplateResponse(
            "change_password.html",
            {"request": request, "error": str(exc)},
            status_code=400,
        )

    user.must_change_password = False

    # Keep the current session, revoke all other sessions for this user.
    for row in db.query(AppSession).filter(
        AppSession.user_id == user.id,
        AppSession.revoked_at.is_(None),
        AppSession.id != request.state.app_session_id,
    ):
        revoke_session(row)

    record(
        db,
        action="PASSWORD_CHANGE",
        status="SUCCESS",
        actor_user_id=user.id,
        target_type="USER",
        target_id=user.id,
        requested={"password": "[REDACTED]"},
        resulting={"must_change_password": False, "other_sessions_revoked": True},
        ip_address=request.state.client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()

    return RedirectResponse("/", 303)


@router.post("/logout")
def logout(request: Request, db: Session = Depends(get_db)):
    session = db.get(AppSession, request.state.app_session_id)
    if not session:
        return RedirectResponse("/login", 303)

    revoke_session(session)
    record(
        db,
        action="LOGOUT",
        status="SUCCESS",
        actor_user_id=session.user_id,
        target_type="SESSION",
        target_id=session.id,
        ip_address=request.state.client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()

    response = RedirectResponse("/login", 303)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response
