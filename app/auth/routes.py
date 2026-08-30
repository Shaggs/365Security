from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session
from app.audit.service import record
from app.auth.middleware import client_ip
from app.auth.service import SESSION_COOKIE, authenticate, create_session, revoke_session
from app.core.config import settings
from app.core.db import get_db

router = APIRouter()

@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return request.app.state.templates.TemplateResponse("login.html", {"request": request, "error": None})

@router.post("/login", response_class=HTMLResponse)
def login(request: Request, email: str = Form(...), password: str = Form(...), db: Session = Depends(get_db)):
    ip = client_ip(request); ua = request.headers.get("user-agent")
    user, reason = authenticate(db, email, password, ip, ua)
    if not user:
        record(db, action="LOGIN", status="FAILED", error=reason, ip_address=ip, user_agent=ua)
        db.commit()
        return request.app.state.templates.TemplateResponse("login.html", {"request": request, "error": "Invalid credentials or account temporarily locked."}, status_code=401)
    raw, session = create_session(db, user, ip, ua, settings.session_hours)
    record(db, action="LOGIN", status="SUCCESS", actor_user_id=user.id, target_type="SESSION", target_id=session.id, ip_address=ip, user_agent=ua)
    db.commit()
    response = RedirectResponse("/", 303)
    forwarded_proto=request.headers.get("x-forwarded-proto","").split(",")[0].strip().lower()
    cookie_secure=request.url.scheme=="https" or forwarded_proto=="https"
    response.set_cookie(SESSION_COOKIE, raw, max_age=settings.session_hours * 3600, httponly=True,
                        secure=cookie_secure, samesite="strict", path="/")
    return response

@router.post("/logout")
def logout(request: Request, db: Session = Depends(get_db)):
    session = db.get(__import__("app.core.security_models", fromlist=["AppSession"]).AppSession, request.state.app_session_id)
    if not session: return RedirectResponse("/login", 303)
    revoke_session(session)
    record(db, action="LOGOUT", status="SUCCESS", actor_user_id=session.user_id,
           target_type="SESSION", target_id=session.id, ip_address=request.state.client_ip,
           user_agent=request.headers.get("user-agent"))
    db.commit()
    response = RedirectResponse("/login", 303); response.delete_cookie(SESSION_COOKIE, path="/")
    return response
