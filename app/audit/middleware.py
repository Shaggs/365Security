import re, uuid
from starlette.middleware.base import BaseHTTPMiddleware
from app.audit.service import record
from app.core.db import SessionLocal

ACTIONS = (
 (re.compile(r"/tenant/\d+/scan$"),"SCAN"), (re.compile(r"/finding/\d+/apply$"),"REMEDIATION"),
 (re.compile(r"/change/\d+/rollback$"),"ROLLBACK"), (re.compile(r"/report/email$"),"REPORT_EMAIL"),
 (re.compile(r"/australia-baseline/stage$"),"CONDITIONAL_ACCESS_STAGE"),
 (re.compile(r"/australia-baseline/enforce$"),"CONDITIONAL_ACCESS_ENFORCE"),
 (re.compile(r"/australia-baseline/disable$"),"CONDITIONAL_ACCESS_DISABLE"),
 (re.compile(r"/security-ops/exchange/.+/disable$"),"EXCHANGE_CHANGE"),
 (re.compile(r"/improvements/apply-selected$"),"IMPROVEMENT_APPLY"),
 (re.compile(r"/harden-now$"),"HARDENING"),
 (re.compile(r"/reports/(assessment|proposal|completion)$"),"REPORT_GENERATE"),
 (re.compile(r"/admin/smtp/test$"),"SMTP_TEST"),
 (re.compile(r"/admin/smtp$"),"SMTP_UPDATE"),
 (re.compile(r"/admin/users"),"USER_ADMIN"),
 (re.compile(r"/admin/sessions/.+/revoke$"),"SESSION_REVOKE"))

def action_for(path):
    for pattern, action in ACTIONS:
        if pattern.search(path): return action
    return "HTTP_MUTATION"

class AuditMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        if request.method in {"GET","HEAD","OPTIONS"} or request.url.path in {"/login","/logout"}:
            return await call_next(request)
        correlation_id=request.headers.get("x-correlation-id") or str(uuid.uuid4())
        error=None
        try:
            response=await call_next(request); code=response.status_code
        except Exception as exc:
            error=exc; code=500
        user=getattr(request.state,"user",None)
        if user:
            match=re.search(r"/tenant/(\d+)",request.url.path)
            db=SessionLocal()
            try:
                record(db,action=action_for(request.url.path),status="SUCCESS" if code<400 else "FAILED",
                  actor_user_id=user.id,tenant_id=int(match.group(1)) if match else None,
                  correlation_id=correlation_id,target_type="HTTP_ROUTE",target_id=request.url.path,
                  resulting={"status_code":code},error=error,ip_address=getattr(request.state,"client_ip",None),
                  user_agent=request.headers.get("user-agent")); db.commit()
            except Exception: db.rollback()
            finally: db.close()
        if error: raise error
        response.headers["X-Correlation-ID"]=correlation_id
        return response
