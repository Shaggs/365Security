
from __future__ import annotations
import copy
from datetime import datetime, timezone
import httpx
from app.services.one_click_harden import apply_actions as apply_core_actions
from app.services.remediation_registry import route_control, public_dict

GRAPH="https://graph.microsoft.com/v1.0"
CORE_ACTIONS={"ca_require_mfa","ca_block_legacy","identity_sspr","authenticator_campaign"}

class RemediationError(RuntimeError): pass

async def _req(token,method,path,json=None):
    url=path if path.startswith("http") else GRAPH+path
    async with httpx.AsyncClient(timeout=60) as client:
        r=await client.request(method,url,headers={"Authorization":f"Bearer {token}","Content-Type":"application/json"},json=json)
    if r.status_code>=400:
        try: detail=r.json()
        except Exception: detail=r.text
        raise RemediationError(f"{method} {path} failed ({r.status_code}): {detail}")
    return r.json() if r.content else {}

async def _authorization_policy(token): return await _req(token,"GET","/policies/authorizationPolicy")

async def _patch_authorization_policy(token,body,verify):
    before=await _authorization_policy(token)
    await _req(token,"PATCH","/policies/authorizationPolicy",body)
    after=await _authorization_policy(token)
    if not verify(after): raise RemediationError("Authorization policy verification did not pass")
    return before,after

def _device_registration_payload(policy):
    body={"userDeviceQuota":policy.get("userDeviceQuota"),
          "multiFactorAuthConfiguration":policy.get("multiFactorAuthConfiguration"),
          "azureADRegistration":copy.deepcopy(policy.get("azureADRegistration") or {}),
          "azureADJoin":copy.deepcopy(policy.get("azureADJoin") or {}),
          "localAdminPassword":copy.deepcopy(policy.get("localAdminPassword") or {})}
    if body["userDeviceQuota"] is None: body["userDeviceQuota"]=50
    if not body["multiFactorAuthConfiguration"]: body["multiFactorAuthConfiguration"]="notRequired"
    return body

async def _put_device_registration(token,mutator,verify):
    before=await _req(token,"GET","/policies/deviceRegistrationPolicy")
    body=_device_registration_payload(before); mutator(body)
    await _req(token,"PUT","/policies/deviceRegistrationPolicy",body)
    after=await _req(token,"GET","/policies/deviceRegistrationPolicy")
    if not verify(after): raise RemediationError("Device registration policy verification failed")
    return before,after

async def handle_entra_laps_enable(token):
    before,after=await _put_device_registration(token,lambda b:b["localAdminPassword"].update({"isEnabled":True}),
        lambda p:bool((p.get("localAdminPassword") or {}).get("isEnabled")))
    return {"handler":"entra_laps_enable","before":{"enabled":(before.get("localAdminPassword") or {}).get("isEnabled")},
            "after":{"enabled":(after.get("localAdminPassword") or {}).get("isEnabled")},"verified":True}

async def handle_entra_device_join_mfa(token):
    before,after=await _put_device_registration(token,lambda b:b.update({"multiFactorAuthConfiguration":"required"}),
        lambda p:p.get("multiFactorAuthConfiguration")=="required")
    return {"handler":"entra_device_join_mfa","before":{"value":before.get("multiFactorAuthConfiguration")},
            "after":{"value":after.get("multiFactorAuthConfiguration")},"verified":True}

async def handle_entra_join_remove_global_admins(token):
    def mutate(b):
        b.setdefault("azureADJoin",{}).setdefault("localAdmins",{})["enableGlobalAdmins"]=False
    before,after=await _put_device_registration(token,mutate,
        lambda p:((p.get("azureADJoin") or {}).get("localAdmins") or {}).get("enableGlobalAdmins") is False)
    return {"handler":"entra_join_remove_global_admins",
            "before":{"enableGlobalAdmins":((before.get("azureADJoin") or {}).get("localAdmins") or {}).get("enableGlobalAdmins")},
            "after":{"enableGlobalAdmins":((after.get("azureADJoin") or {}).get("localAdmins") or {}).get("enableGlobalAdmins")},"verified":True}

async def handle_entra_disable_user_consent(token):
    before=await _authorization_policy(token)
    current=((before.get("defaultUserRolePermissions") or {}).get("permissionGrantPoliciesAssigned") or [])
    preserved=[x for x in current if str(x).lower().startswith("managepermissiongrantsforownedresource.")]
    await _req(token,"PATCH","/policies/authorizationPolicy",{"defaultUserRolePermissions":{"permissionGrantPoliciesAssigned":preserved}})
    after=await _authorization_policy(token)
    assigned=((after.get("defaultUserRolePermissions") or {}).get("permissionGrantPoliciesAssigned") or [])
    if any(str(x).lower().startswith("managepermissiongrantsforself.") for x in assigned):
        raise RemediationError("User consent verification failed")
    return {"handler":"entra_disable_user_consent","before":{"assigned":current},"after":{"assigned":assigned},"verified":True}

async def handle_entra_block_risky_consent(token):
    before,after=await _patch_authorization_policy(token,{"allowUserConsentForRiskyApps":False},
        lambda p:p.get("allowUserConsentForRiskyApps") is False)
    return {"handler":"entra_block_risky_consent","before":{"value":before.get("allowUserConsentForRiskyApps")},
            "after":{"value":after.get("allowUserConsentForRiskyApps")},"verified":True}

async def handle_entra_block_msol(token):
    before,after=await _patch_authorization_policy(token,{"blockMsolPowerShell":True},lambda p:p.get("blockMsolPowerShell") is True)
    return {"handler":"entra_block_msol","before":{"value":before.get("blockMsolPowerShell")},
            "after":{"value":after.get("blockMsolPowerShell")},"verified":True}

async def _patch_default_role_permission(token,name,value):
    before=await _authorization_policy(token)
    current=copy.deepcopy(before.get("defaultUserRolePermissions") or {}); current[name]=value
    await _req(token,"PATCH","/policies/authorizationPolicy",{"defaultUserRolePermissions":current})
    after=await _authorization_policy(token); observed=(after.get("defaultUserRolePermissions") or {}).get(name)
    if observed != value: raise RemediationError(f"defaultUserRolePermissions.{name} verification failed: {observed!r}")
    return before,after

async def handle_entra_disable_user_app_registration(token):
    before,after=await _patch_default_role_permission(token,"allowedToCreateApps",False)
    return {"handler":"entra_disable_user_app_registration","before":{"value":(before.get("defaultUserRolePermissions") or {}).get("allowedToCreateApps")},
            "after":{"value":(after.get("defaultUserRolePermissions") or {}).get("allowedToCreateApps")},"verified":True}

async def handle_entra_disable_user_security_groups(token):
    before,after=await _patch_default_role_permission(token,"allowedToCreateSecurityGroups",False)
    return {"handler":"entra_disable_user_security_groups","before":{"value":(before.get("defaultUserRolePermissions") or {}).get("allowedToCreateSecurityGroups")},
            "after":{"value":(after.get("defaultUserRolePermissions") or {}).get("allowedToCreateSecurityGroups")},"verified":True}

async def handle_entra_restrict_guest_invites(token):
    before,after=await _patch_authorization_policy(token,{"allowInvitesFrom":"adminsAndGuestInviters"},
        lambda p:p.get("allowInvitesFrom")=="adminsAndGuestInviters")
    return {"handler":"entra_restrict_guest_invites","before":{"value":before.get("allowInvitesFrom")},
            "after":{"value":after.get("allowInvitesFrom")},"verified":True}

HANDLERS={"entra_laps_enable":handle_entra_laps_enable,"entra_device_join_mfa":handle_entra_device_join_mfa,
"entra_join_remove_global_admins":handle_entra_join_remove_global_admins,"entra_disable_user_consent":handle_entra_disable_user_consent,
"entra_block_risky_consent":handle_entra_block_risky_consent,"entra_block_msol":handle_entra_block_msol,
"entra_disable_user_app_registration":handle_entra_disable_user_app_registration,
"entra_disable_user_security_groups":handle_entra_disable_user_security_groups,
"entra_restrict_guest_invites":handle_entra_restrict_guest_invites}

def plan_for_finding(finding):
    raw=finding.raw or {}
    status=raw.get("_catalogStatus") or ("COMPLETE" if finding.max_score and finding.current_score>=finding.max_score else "PARTIAL" if finding.current_score else "OUTSTANDING")
    control=dict(raw); control.setdefault("title",finding.title); control.setdefault("controlName",finding.control_id); control.setdefault("controlCategory",finding.category)
    route=route_control(control,status=status); data=public_dict(route)
    data.update({"finding_id":finding.id,"control_id":finding.control_id,"title":finding.title,"status":status,
                 "gain":float(finding.possible_gain or 0),"category":finding.category,
                 "implementation":finding.implementation or control.get("remediation") or "",
                 "license":finding.license_note or "Confirm tenant licensing and workload availability."})
    return data

async def execute_handler(token,handler):
    if handler in CORE_ACTIONS:
        result=await apply_core_actions(token,[handler],include_geo=False)
        return {"handler":handler,"verified":True,"core":result}
    fn=HANDLERS.get(handler)
    if not fn: raise RemediationError(f"No executable handler registered for {handler}")
    return await fn(token)

async def execute_findings(token,findings,include_confirm=False):
    planned=[plan_for_finding(f) for f in findings]; runnable=[]; skipped=[]; seen=set()
    for item in planned:
        handler=item.get("handler"); mode=item.get("mode")
        if not handler or mode not in {"AUTO","CONFIRM"}:
            skipped.append({**item,"result":"NOT_AUTOMATABLE"}); continue
        if mode=="CONFIRM" and not include_confirm:
            skipped.append({**item,"result":"REQUIRES_EXPLICIT_CONFIRMATION"}); continue
        if handler in seen:
            skipped.append({**item,"result":"DUPLICATE_HANDLER"}); continue
        seen.add(handler); runnable.append(item)
    results=[]; failures=[]
    for item in runnable:
        started=datetime.now(timezone.utc).isoformat()
        try:
            result=await execute_handler(token,item["handler"])
            results.append({**item,"started_at":started,"status":"SUCCESS","verification":result})
        except Exception as exc:
            failures.append({**item,"started_at":started,"status":"FAILED","error":str(exc)})
    return {"requested":len(planned),"executed":len(results)+len(failures),"succeeded":len(results),"failed":len(failures),
            "results":results,"failures":failures,"skipped":skipped}
