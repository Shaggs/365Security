import json, secrets, msal, uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import RedirectResponse, HTMLResponse, Response
from sqlalchemy.orm import Session, object_session
from app.core.db import get_db
from app.core.models import Tenant, Scan, Finding, Change
from app.core.security_models import Operation, AuditEvent
from app.audit.service import record
from app.core.crypto import encrypt, decrypt
from app.core.config import settings
from app.graph.auth import client, auth_url, READ_SCOPES, REMEDIATION_SCOPES
from app.services.scanner import scan_tenant
from app.services.one_click_harden import harden, apply_actions
from app.services.remediation_engine import execute_findings, plan_for_finding
from app.services.improvement_actions import build_view
from app.services.security_ops_actions import action_center_inventory, disable_exchange_rule
from app.services.security_ops import posture
from app.services.ca_enforcement import get_baseline_status, enforce_baseline, disable_baseline
from app.services.ca_automation import stage_australia_baseline
from app.services.remediation_planner import build_remediation_plan
from app.services.account_intelligence import account_inventory
from app.services.remediation import apply, rollback
from app.services.reports import proposal_pdf, completion_pdf
from app.services.emailer import send_pdf

router = APIRouter()

def cache_for(tenant):
    cache = msal.SerializableTokenCache()
    if tenant and tenant.token_cache_enc:
        cache.deserialize(decrypt(tenant.token_cache_enc))
    return cache

def token_for(tenant, elevated=False):
    cache = cache_for(tenant); app = client(tenant.tenant_id, cache)
    accounts = app.get_accounts()
    if not accounts: return None
    scopes = REMEDIATION_SCOPES if elevated else READ_SCOPES
    result = app.acquire_token_silent(scopes, account=accounts[0])
    if cache.has_state_changed:
        tenant.token_cache_enc=encrypt(cache.serialize())
        db=object_session(tenant)
        if db: db.commit()
    return result.get("access_token") if result else None

@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    tenants = db.query(Tenant).order_by(Tenant.display_name).all()
    return request.app.state.templates.TemplateResponse("dashboard.html", {"request":request,"tenants":tenants})

@router.get("/auth/login")
def login(
    request: Request,
    elevated: bool = False,
    tenant: str | None = None,
):
    state = secrets.token_urlsafe(24)
    request.session["oauth_state"] = state
    request.session["elevated"] = elevated
    request.session["authority_tenant"] = tenant

    return RedirectResponse(
        auth_url(
            state,
            elevated,
            authority_tenant=tenant,
        )
    )

@router.get("/auth/callback")
def callback(request: Request, code: str, state: str, db: Session=Depends(get_db)):
    if state != request.session.get("oauth_state"): raise HTTPException(400,"OAuth state mismatch")
    cache=msal.SerializableTokenCache(); authority_tenant = request.session.get("authority_tenant")
    app = client(authority_tenant=authority_tenant, cache=cache)
    result=app.acquire_token_by_authorization_code(code, scopes=REMEDIATION_SCOPES if request.session.get("elevated") else READ_SCOPES, redirect_uri=settings.ms_redirect_uri)
    if "access_token" not in result: raise HTTPException(400, result.get("error_description","Microsoft login failed"))
    claims=result.get("id_token_claims",{}); tid=claims.get("tid"); name=claims.get("name") or claims.get("preferred_username") or "Microsoft 365 Tenant"
    tenant=db.query(Tenant).filter_by(tenant_id=tid).first()
    if not tenant: tenant=Tenant(tenant_id=tid, display_name=name); db.add(tenant); db.flush()
    tenant.token_cache_enc=encrypt(cache.serialize()); db.commit()
    return RedirectResponse(f"/tenant/{tenant.id}")

@router.get("/tenant/{tenant_id}", response_class=HTMLResponse)
def tenant_page(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id); 
    if not t: raise HTTPException(404)
    scans=db.query(Scan).filter_by(tenant_id_fk=t.id).order_by(Scan.created_at.desc()).all(); latest=scans[0] if scans else None
    findings=db.query(Finding).filter_by(scan_id=latest.id).order_by(Finding.possible_gain.desc()).all() if latest else []
    changes=db.query(Change).filter_by(tenant_id_fk=t.id).order_by(Change.created_at.desc()).limit(20).all()
    audit_events=db.query(AuditEvent).filter(AuditEvent.tenant_id_fk==t.id).order_by(AuditEvent.created_at.desc()).limit(30).all()
    return request.app.state.templates.TemplateResponse("tenant.html", {"request":request,"tenant":t,"latest":latest,"scans":scans,"findings":findings,"changes":changes,"audit_events":audit_events})

@router.post("/tenant/{tenant_id}/scan")
async def run_scan(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t: raise HTTPException(404,"Tenant not found")
    token=token_for(t)
    if not token: return RedirectResponse(f"/auth/login?tenant={t.tenant_id}",303)
    await scan_tenant(db,t,token,scan_type="MANUAL",initiated_by_user_id=request.state.user.id)
    return RedirectResponse(f"/tenant/{t.id}",303)

@router.post("/finding/{finding_id}/apply")
async def remediate(finding_id:int, request:Request, db:Session=Depends(get_db)):
    f=db.get(Finding,finding_id)
    if not f: raise HTTPException(404,"Finding not found")
    t=f.scan.tenant; token=token_for(t,elevated=True)
    if not token: return RedirectResponse(f"/auth/login?elevated=true&tenant={t.tenant_id}",303)
    op=Operation(correlation_id=str(uuid.uuid4()),tenant_id_fk=t.id,actor_user_id=request.state.user.id,operation_type="REMEDIATION",status="PENDING",target_type="FINDING",target_id=str(f.id),requested_state={"action_key":f.remediation_key},before_scan_id=f.scan_id)
    db.add(op); db.commit()
    change=await apply(db,t,f,token,requested_by=request.state.user.email); change.operation_id=op.id
    if change.status=="APPLIED":
        after=await scan_tenant(db,t,token,scan_type="POST_HARDENING",initiated_by_user_id=request.state.user.id,operation_id=op.id); op.after_scan_id=after.id; op.status="SUCCESS"
    else: op.status="FAILED"
    op.completed_at=datetime.now(timezone.utc)
    record(db,action="REMEDIATION",status=op.status,actor_user_id=request.state.user.id,tenant_id=t.id,operation_id=op.id,correlation_id=op.correlation_id,target_type="FINDING",target_id=f.id,before=change.before_state,requested=op.requested_state,resulting=change.after_state,verification={"post_scan_id":op.after_scan_id},error=change.result_message if op.status=="FAILED" else None,ip_address=request.state.client_ip,user_agent=request.headers.get("user-agent")); db.commit()
    return RedirectResponse(f"/tenant/{t.id}",303)

@router.post("/change/{change_id}/rollback")
async def undo(change_id:int, db:Session=Depends(get_db)):
    c=db.get(Change,change_id); t=db.get(Tenant,c.tenant_id_fk); token=token_for(t,elevated=True)
    if not token: return RedirectResponse("/auth/login?elevated=true",303)
    await rollback(db,c,token); return RedirectResponse(f"/tenant/{t.id}",303)


@router.post("/tenant/{tenant_id}/report/email")
def email_report(tenant_id:int, report_type:str=Form(...), to_addr:str=Form(...), db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id); scans=db.query(Scan).filter_by(tenant_id_fk=t.id).order_by(Scan.created_at.desc()).limit(2).all()
    if not scans: raise HTTPException(400,"No scan")
    if report_type=="proposal":
        s=scans[0]; fs=db.query(Finding).filter_by(scan_id=s.id).order_by(Finding.possible_gain.desc()).all(); pdf=proposal_pdf(t,s,fs); fn="security-improvement-proposal.pdf"; subject=f"Microsoft 365 Security Improvement Proposal - {t.display_name}"
    else:
        if len(scans)<2: raise HTTPException(400,"Need before/after scans")
        after,before=scans[0],scans[1]; fs=db.query(Finding).filter_by(scan_id=before.id).all(); cs=db.query(Change).filter(Change.tenant_id_fk==t.id,Change.created_at>=before.created_at).all(); pdf=completion_pdf(t,before,after,fs,cs); fn="security-remediation-report.pdf"; subject=f"Microsoft 365 Security Remediation Report - {t.display_name}"
    send_pdf(to_addr,subject,"Please find the attached Microsoft 365 security report.",fn,pdf,db=db)
    return RedirectResponse(f"/tenant/{t.id}",303)


@router.get("/tenant/{tenant_id}/accounts", response_class=HTMLResponse)
async def tenant_accounts(tenant_id:int, request:Request, view:str="all", db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t: raise HTTPException(404,"Tenant not found")
    token=token_for(t)
    if not token: return RedirectResponse("/auth/login",303)
    try:
        rows=await account_inventory(token); error=None
    except Exception as e:
        rows=[]; error=str(e)
    def keep(x):
        if view=="active_unlicensed": return x["enabled"] and not x["licensed"] and not x["guest"]
        if view=="active_licensed": return x["enabled"] and x["licensed"] and not x["guest"]
        if view=="blocked": return not x["enabled"] and not x["guest"]
        if view=="privileged": return x["enabled"] and x["privileged"] and not x["guest"]
        if view=="mfa_missing": return x["enabled"] and not x["guest"] and x["mfa_registered"] is False
        if view=="guests": return x["guest"]
        return True
    rows=[x for x in rows if keep(x)]
    rows.sort(key=lambda x:(not x["privileged"],x["name"].lower(),x["upn"].lower()))
    return request.app.state.templates.TemplateResponse("accounts.html",
      {"request":request,"tenant":t,"accounts":rows,"view":view,"error":error})


@router.get("/tenant/{tenant_id}/remediation", response_class=HTMLResponse)
def remediation_center(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t:
        raise HTTPException(404,"Tenant not found")
    latest=db.query(Scan).filter_by(tenant_id_fk=t.id).order_by(Scan.created_at.desc()).first()
    if not latest:
        return RedirectResponse(f"/tenant/{t.id}",303)
    fs=db.query(Finding).filter_by(scan_id=latest.id).order_by(Finding.possible_gain.desc()).all()
    ti=(latest.payload or {}).get("tenantIntelligence",{})
    plan=build_remediation_plan(ti,fs)
    return request.app.state.templates.TemplateResponse(
        "remediation.html",
        {"request":request,"tenant":t,"latest":latest,"plan":plan}
    )

@router.get("/finding/{finding_id}/preview", response_class=HTMLResponse)
def finding_preview(finding_id:int, request:Request, db:Session=Depends(get_db)):
    f=db.get(Finding,finding_id)
    if not f:
        raise HTTPException(404,"Finding not found")
    t=f.scan.tenant
    item={
        "title":f.title,
        "severity":f.risk or "MEDIUM",
        "cost":f.cost_band or "Review",
        "effort":f.effort or "MEDIUM",
        "mode":"REPORT_ONLY" if f.automatable else "MANUAL_REVIEW",
        "detail":f.rationale or "",
        "action":f.implementation or ""
    }
    return request.app.state.templates.TemplateResponse(
        "remediation_preview.html",
        {"request":request,"tenant":t,"finding":f,"item":item}
    )

@router.get("/tenant/{tenant_id}/ca-preview", response_class=HTMLResponse)
def ca_preview(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t:
        raise HTTPException(404,"Tenant not found")
    return request.app.state.templates.TemplateResponse(
        "ca_preview.html",
        {"request":request,"tenant":t}
    )



@router.get("/tenant/{tenant_id}/australia-baseline", response_class=HTMLResponse)
def australia_baseline_page(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t: raise HTTPException(404,"Tenant not found")
    return request.app.state.templates.TemplateResponse("australia_baseline.html",{"request":request,"tenant":t})

@router.post("/tenant/{tenant_id}/australia-baseline/stage", response_class=HTMLResponse)
async def australia_baseline_stage(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t: raise HTTPException(404,"Tenant not found")
    token=token_for(t,elevated=True)
    if not token:
        return RedirectResponse(f"/auth/login?elevated=true&tenant={t.tenant_id}",303)
    try:
        result=await stage_australia_baseline(token)
    except Exception as e:
        return request.app.state.templates.TemplateResponse("australia_baseline_error.html",{"request":request,"tenant":t,"error":str(e)})
    return request.app.state.templates.TemplateResponse("australia_baseline_result.html",{"request":request,"tenant":t,"result":result})



@router.get("/tenant/{tenant_id}/australia-baseline/enforce-preview", response_class=HTMLResponse)
async def australia_enforce_preview(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t:
        raise HTTPException(404,"Tenant not found")
    token=token_for(t,elevated=True)
    if not token:
        return RedirectResponse(f"/auth/login?elevated=true&tenant={t.tenant_id}",303)
    try:
        status=await get_baseline_status(token)
    except Exception as e:
        return request.app.state.templates.TemplateResponse(
            "australia_enforcement_error.html",
            {"request":request,"tenant":t,"error":str(e)}
        )
    return request.app.state.templates.TemplateResponse(
        "australia_enforce.html",
        {"request":request,"tenant":t,"status":status}
    )

@router.post("/tenant/{tenant_id}/australia-baseline/enforce", response_class=HTMLResponse)
async def australia_enforce(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t:
        raise HTTPException(404,"Tenant not found")
    token=token_for(t,elevated=True)
    if not token:
        return RedirectResponse(f"/auth/login?elevated=true&tenant={t.tenant_id}",303)
    try:
        results=await enforce_baseline(token)
    except Exception as e:
        return request.app.state.templates.TemplateResponse(
            "australia_enforcement_error.html",
            {"request":request,"tenant":t,"error":str(e)}
        )
    return request.app.state.templates.TemplateResponse(
        "australia_enforced.html",
        {"request":request,"tenant":t,"payload":results}
    )

@router.post("/tenant/{tenant_id}/australia-baseline/disable", response_class=HTMLResponse)
async def australia_disable(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t:
        raise HTTPException(404,"Tenant not found")
    token=token_for(t,elevated=True)
    if not token:
        return RedirectResponse(f"/auth/login?elevated=true&tenant={t.tenant_id}",303)
    try:
        results=await disable_baseline(token)
    except Exception as e:
        return request.app.state.templates.TemplateResponse(
            "australia_enforcement_error.html",
            {"request":request,"tenant":t,"error":str(e)}
        )
    return request.app.state.templates.TemplateResponse(
        "australia_disabled.html",
        {"request":request,"tenant":t,"payload":results}
    )



@router.get("/tenant/{tenant_id}/security-ops", response_class=HTMLResponse)
async def security_ops(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t: raise HTTPException(404,"Tenant not found")
    token=token_for(t)
    if not token: return RedirectResponse(f"/auth/login?tenant={t.tenant_id}",303)
    p=await posture(token)
    return request.app.state.templates.TemplateResponse("security_ops.html",{"request":request,"tenant":t,"p":p})

@router.get("/fleet", response_class=HTMLResponse)
def fleet(request:Request, db:Session=Depends(get_db)):
    tenants=db.query(Tenant).order_by(Tenant.display_name).all()
    rows=[]
    for t in tenants:
        scan=db.query(Scan).filter_by(tenant_id_fk=t.id).order_by(Scan.created_at.desc()).first()
        rows.append({"tenant":t,"scan":scan})
    rows.sort(key=lambda x: x["scan"].percent if x["scan"] else -1)
    return request.app.state.templates.TemplateResponse("fleet.html",{"request":request,"rows":rows})



@router.get("/tenant/{tenant_id}/security-ops/actions", response_class=HTMLResponse)
async def security_ops_actions(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t:
        raise HTTPException(404,"Tenant not found")

    token=token_for(t)
    if not token:
        return RedirectResponse(f"/auth/login?tenant={t.tenant_id}",303)

    inv=await action_center_inventory(token)

    return request.app.state.templates.TemplateResponse(
        "security_ops_actions.html",
        {"request":request,"tenant":t,"inv":inv}
    )

@router.post("/tenant/{tenant_id}/security-ops/exchange/{user_id}/{rule_id}/disable", response_class=HTMLResponse)
async def security_ops_disable_exchange_rule(tenant_id:int, user_id:str, rule_id:str, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t:
        raise HTTPException(404,"Tenant not found")

    token=token_for(t,elevated=True)
    if not token:
        return RedirectResponse(
            f"/auth/login?elevated=true&tenant={t.tenant_id}",
            303
        )

    try:
        result=await disable_exchange_rule(token,user_id,rule_id)
    except Exception as e:
        return request.app.state.templates.TemplateResponse(
            "australia_enforcement_error.html",
            {"request":request,"tenant":t,"error":str(e)}
        )

    return request.app.state.templates.TemplateResponse(
        "security_ops_action_result.html",
        {"request":request,"tenant":t,"result":result}
    )



@router.get("/tenant/{tenant_id}/improvements", response_class=HTMLResponse)
def improvement_actions(tenant_id:int, request:Request, status:str="", category:str="",
                        automation:str="", db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t: raise HTTPException(404,"Tenant not found")
    latest=db.query(Scan).filter(Scan.tenant_id_fk==t.id).order_by(Scan.created_at.desc()).first()
    if not latest: return RedirectResponse(f"/tenant/{t.id}",303)
    fs=db.query(Finding).filter(Finding.scan_id==latest.id).all()
    rows,categories,summary=build_view(latest,fs,status=status,category=category,automation=automation)
    return request.app.state.templates.TemplateResponse("improvements.html",
        {"request":request,"tenant":t,"latest":latest,"rows":rows,"categories":categories,
         "summary":summary,"filters":{"status":status,"category":category,"automation":automation}})

@router.post("/tenant/{tenant_id}/improvements/apply-selected", response_class=HTMLResponse)
async def apply_selected_improvements(tenant_id:int, request:Request, selected:list[int]=Form(default=[]), db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t: raise HTTPException(404,"Tenant not found")
    before=db.query(Scan).filter(Scan.tenant_id_fk==t.id).order_by(Scan.created_at.desc()).first()
    if not before: raise HTTPException(409,"Run and review a security scan first")
    fs=(db.query(Finding).filter(Finding.id.in_(selected),Finding.scan_id==before.id).all() if selected else [])
    if not fs: raise HTTPException(400,"Select at least one executable improvement")
    plans=[plan_for_finding(f) for f in fs]
    executable=[x for x in plans if x.get("mode") in {"AUTO","CONFIRM"} and x.get("handler")]
    if not executable: raise HTTPException(400,"Selected recommendations do not have executable handlers")
    token=token_for(t,elevated=True)
    if not token: return RedirectResponse(f"/auth/login?elevated=true&tenant={t.tenant_id}",303)
    op=Operation(correlation_id=str(uuid.uuid4()),tenant_id_fk=t.id,actor_user_id=request.state.user.id,
        operation_type="REMEDIATION",status="PENDING",target_type="TENANT",target_id=str(t.id),
        requested_state={"workflow":"V21_SELECTED_REMEDIATION","finding_ids":[f.id for f in fs],
                         "handlers":[x.get("handler") for x in executable]},before_scan_id=before.id)
    db.add(op); db.commit()
    payload=await execute_findings(token,fs,include_confirm=True)
    after=await scan_tenant(db,t,token,scan_type="POST_HARDENING",initiated_by_user_id=request.state.user.id,operation_id=op.id)
    op.after_scan_id=after.id; op.status="SUCCESS" if payload["failed"]==0 else ("PARTIAL" if payload["succeeded"] else "FAILED")
    op.completed_at=datetime.now(timezone.utc)
    record(db,action="V21_REMEDIATION_SELECTED",status=op.status,actor_user_id=request.state.user.id,tenant_id=t.id,
        operation_id=op.id,correlation_id=op.correlation_id,target_type="TENANT",target_id=t.id,requested=op.requested_state,
        resulting=payload,verification={"post_scan_id":after.id,"before_secure_score":before.percent,"after_secure_score":after.percent},
        ip_address=request.state.client_ip,user_agent=request.headers.get("user-agent"))
    db.commit()
    return request.app.state.templates.TemplateResponse("harden_done.html",{"request":request,"tenant":t,"payload":payload})

@router.post("/tenant/{tenant_id}/improvements/fix-all-safe", response_class=HTMLResponse)
async def fix_all_safe_improvements(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t: raise HTTPException(404,"Tenant not found")
    before=db.query(Scan).filter(Scan.tenant_id_fk==t.id).order_by(Scan.created_at.desc()).first()
    if not before: raise HTTPException(409,"Run a security scan first")
    findings=db.query(Finding).filter(Finding.scan_id==before.id).all()
    selected=[]
    for f in findings:
        p=plan_for_finding(f)
        if p.get("mode")=="AUTO" and p.get("safe_for_fix_all") and p.get("status") in {"OUTSTANDING","PARTIAL"} and p.get("handler"):
            selected.append(f)
    if not selected: raise HTTPException(409,"No applicable safe one-click fixes are available in the latest scan")
    token=token_for(t,elevated=True)
    if not token: return RedirectResponse(f"/auth/login?elevated=true&tenant={t.tenant_id}",303)
    plans=[plan_for_finding(f) for f in selected]
    op=Operation(correlation_id=str(uuid.uuid4()),tenant_id_fk=t.id,actor_user_id=request.state.user.id,
        operation_type="HARDENING",status="PENDING",target_type="TENANT",target_id=str(t.id),
        requested_state={"workflow":"V21_FIX_ALL_SAFE","finding_ids":[f.id for f in selected],
                         "handlers":[p["handler"] for p in plans]},before_scan_id=before.id)
    db.add(op); db.commit()
    payload=await execute_findings(token,selected,include_confirm=False)
    after=await scan_tenant(db,t,token,scan_type="POST_HARDENING",initiated_by_user_id=request.state.user.id,operation_id=op.id)
    op.after_scan_id=after.id; op.status="SUCCESS" if payload["failed"]==0 else ("PARTIAL" if payload["succeeded"] else "FAILED")
    op.completed_at=datetime.now(timezone.utc)
    record(db,action="V21_FIX_ALL_SAFE",status=op.status,actor_user_id=request.state.user.id,tenant_id=t.id,
        operation_id=op.id,correlation_id=op.correlation_id,target_type="TENANT",target_id=t.id,requested=op.requested_state,
        resulting=payload,verification={"post_scan_id":after.id,"before_secure_score":before.percent,"after_secure_score":after.percent},
        ip_address=request.state.client_ip,user_agent=request.headers.get("user-agent"))
    db.commit()
    return request.app.state.templates.TemplateResponse("harden_done.html",{"request":request,"tenant":t,"payload":payload})


@router.get("/tenant/{tenant_id}/harden")
def harden_preview(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t: raise HTTPException(404,"Tenant not found")
    return RedirectResponse(f"/tenant/{t.id}/improvements?automation=safe",303)


@router.post("/tenant/{tenant_id}/harden-now", response_class=HTMLResponse)
async def harden_now(tenant_id:int, request:Request, db:Session=Depends(get_db)):
    t=db.get(Tenant,tenant_id)
    if not t: raise HTTPException(404,"Tenant not found")
    before=db.query(Scan).filter(Scan.tenant_id_fk==t.id).order_by(Scan.created_at.desc()).first()
    if not before: raise HTTPException(409,"Run and review a pre-hardening scan first")
    token=token_for(t,elevated=True)
    if not token: return RedirectResponse(f"/auth/login?elevated=true&tenant={t.tenant_id}",303)
    op=Operation(correlation_id=str(uuid.uuid4()),tenant_id_fk=t.id,actor_user_id=request.state.user.id,operation_type="HARDENING",status="PENDING",target_type="TENANT",target_id=str(t.id),requested_state={"workflow":"AUSTRALIA_BASELINE"},before_scan_id=before.id)
    db.add(op); db.commit()
    try:
        payload=await harden(token)
        after=await scan_tenant(db,t,token,scan_type="POST_HARDENING",initiated_by_user_id=request.state.user.id,operation_id=op.id)
        op.after_scan_id=after.id; op.status="SUCCESS"; op.completed_at=datetime.now(timezone.utc)
        record(db,action="HARDENING",status="SUCCESS",actor_user_id=request.state.user.id,tenant_id=t.id,operation_id=op.id,correlation_id=op.correlation_id,target_type="TENANT",target_id=t.id,requested=op.requested_state,resulting=payload,verification={"post_scan_id":after.id},ip_address=request.state.client_ip,user_agent=request.headers.get("user-agent")); db.commit()
    except Exception as e:
        op.status="FAILED"; op.completed_at=datetime.now(timezone.utc); record(db,action="HARDENING",status="FAILED",actor_user_id=request.state.user.id,tenant_id=t.id,operation_id=op.id,correlation_id=op.correlation_id,target_type="TENANT",target_id=t.id,requested=op.requested_state,error=e,ip_address=request.state.client_ip,user_agent=request.headers.get("user-agent")); db.commit()
        return request.app.state.templates.TemplateResponse("australia_enforcement_error.html",{"request":request,"tenant":t,"error":str(e)},status_code=502)
    return request.app.state.templates.TemplateResponse("harden_done.html",{"request":request,"tenant":t,"payload":payload})
