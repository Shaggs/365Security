from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session
from app.audit.service import record
from app.auth.passwords import hash_password
from app.core.db import get_db
from app.core.security_models import AppSession, AuditEvent, User

router=APIRouter(prefix="/admin")
ROLES={"ADMIN","TECHNICIAN","READ_ONLY"}
def admin(request):
    if request.state.user.role!="ADMIN": raise HTTPException(403,"Administrator role required")

def context(request): return {"request":request}

@router.get("/users",response_class=HTMLResponse)
def users_page(request:Request,db:Session=Depends(get_db)):
    admin(request); users=db.query(User).order_by(User.display_name).all()
    return request.app.state.templates.TemplateResponse("admin_users.html",{"request":request,"users":users})

@router.post("/users")
def create_user(request:Request,email:str=Form(...),display_name:str=Form(...),role:str=Form(...),password:str=Form(...),db:Session=Depends(get_db)):
    admin(request); email=email.strip().lower()
    if role not in ROLES: raise HTTPException(400,"Invalid role")
    if db.query(User).filter(User.email==email).first(): raise HTTPException(409,"User already exists")
    user=User(email=email,display_name=display_name.strip(),role=role,password_hash=hash_password(password)); db.add(user); db.flush()
    record(db,action="CONFIG_USER_CREATE",status="SUCCESS",actor_user_id=request.state.user.id,target_type="USER",target_id=user.id,requested={"email":email,"display_name":display_name,"role":role,"enabled":True},ip_address=request.state.client_ip,user_agent=request.headers.get("user-agent")); db.commit()
    return RedirectResponse("/admin/users",303)

@router.post("/users/{user_id}/enabled")
def set_enabled(user_id:int,request:Request,enabled:bool=Form(...),db:Session=Depends(get_db)):
    admin(request); user=db.get(User,user_id)
    if not user: raise HTTPException(404)
    if user.id==request.state.user.id and not enabled: raise HTTPException(400,"You cannot disable your own account")
    before={"enabled":user.enabled}; user.enabled=enabled
    if not enabled:
        for session in db.query(AppSession).filter(AppSession.user_id==user.id,AppSession.revoked_at.is_(None)): session.revoked_at=__import__('datetime').datetime.now(__import__('datetime').timezone.utc)
    record(db,action="CONFIG_USER_ENABLED",status="SUCCESS",actor_user_id=request.state.user.id,target_type="USER",target_id=user.id,before=before,requested={"enabled":enabled},resulting={"enabled":enabled},ip_address=request.state.client_ip,user_agent=request.headers.get("user-agent")); db.commit()
    return RedirectResponse("/admin/users",303)

@router.post("/users/{user_id}/password")
def reset_password(user_id:int,request:Request,password:str=Form(...),db:Session=Depends(get_db)):
    admin(request); user=db.get(User,user_id)
    if not user: raise HTTPException(404)
    user.password_hash=hash_password(password)
    for session in db.query(AppSession).filter(AppSession.user_id==user.id,AppSession.revoked_at.is_(None)): session.revoked_at=__import__('datetime').datetime.now(__import__('datetime').timezone.utc)
    record(db,action="CONFIG_USER_PASSWORD_RESET",status="SUCCESS",actor_user_id=request.state.user.id,target_type="USER",target_id=user.id,requested={"password":"[REDACTED]"},resulting={"sessions_revoked":True},ip_address=request.state.client_ip,user_agent=request.headers.get("user-agent")); db.commit()
    return RedirectResponse("/admin/users",303)

@router.get("/audit",response_class=HTMLResponse)
def audit_page(request:Request,db:Session=Depends(get_db)):
    admin(request); rows=db.query(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(500).all()
    return request.app.state.templates.TemplateResponse("audit.html",{"request":request,"events":rows})
