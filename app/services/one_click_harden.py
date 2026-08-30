import asyncio
import httpx
GRAPH="https://graph.microsoft.com/v1.0"
NAMES=["MSA - GEO - Block Outside Australia","MSA - MFA - Require MFA","MSA - LEGACY - Block Legacy Authentication"]

class HardenError(RuntimeError):
    pass

async def req(token,method,path,json=None):
    async with httpx.AsyncClient(timeout=45) as c:
        r=await c.request(method,GRAPH+path,headers={"Authorization":f"Bearer {token}","Content-Type":"application/json"},json=json)
    if r.status_code>=400:
        try: detail=r.json()
        except Exception: detail=r.text
        raise HardenError(f"{method} {path} failed ({r.status_code}): {detail}")
    return r.json() if r.content else {}

def excluded_users(policy):
    return (((policy.get("conditions") or {}).get("users") or {}).get("excludeUsers") or [])

async def get_security_defaults(token):
    return await req(token,"GET","/policies/identitySecurityDefaultsEnforcementPolicy")

async def set_security_defaults(token,enabled):
    expected=bool(enabled)
    await req(token,"PATCH","/policies/identitySecurityDefaultsEnforcementPolicy",{"isEnabled":expected})
    observed=None
    for attempt in range(15):
        chk=await get_security_defaults(token)
        observed=bool(chk.get("isEnabled"))
        if observed == expected:
            return chk
        if attempt < 14:
            await asyncio.sleep(2)
    raise HardenError(f"Security Defaults verification timed out: expected {expected}, last observed {observed}")

async def managed_policies(token):
    rows=(await req(token,"GET","/identity/conditionalAccess/policies")).get("value",[])
    return {p.get("displayName"):p for p in rows if p.get("displayName") in NAMES}

async def rollback(token,changed,restore_sd):
    notes=[]
    for pid,name in changed:
        try:
            await req(token,"PATCH",f"/identity/conditionalAccess/policies/{pid}",{"state":"disabled"})
            notes.append("disabled "+name)
        except Exception as e:
            notes.append("FAILED disabling "+name+": "+str(e))
    if restore_sd:
        try:
            await set_security_defaults(token,True)
            notes.append("restored Security Defaults")
        except Exception as e:
            notes.append("FAILED restoring Security Defaults: "+str(e))
    return notes

async def harden(token):
    found=await managed_policies(token)
    missing=[n for n in NAMES if n not in found]
    if missing:
        raise HardenError("Stage Australia baseline first. Missing: "+", ".join(missing))
    unsafe=[n for n in NAMES if len(excluded_users(found[n]))<1]
    if unsafe:
        raise HardenError("SAFETY STOP: no excluded admin/emergency account on: "+", ".join(unsafe))

    sd_before=await get_security_defaults(token)
    sd_was_enabled=bool(sd_before.get("isEnabled"))
    changed=[]
    results=[]

    try:
        if sd_was_enabled:
            await set_security_defaults(token,False)
            results.append({"item":"Microsoft Security Defaults","before":"ENABLED","after":"DISABLED","verified":"YES","reason":"Replaced by explicit Conditional Access baseline"})
        else:
            results.append({"item":"Microsoft Security Defaults","before":"DISABLED","after":"DISABLED","verified":"YES","reason":"Already disabled"})

        found=await managed_policies(token)
        for name in NAMES:
            p=found[name]
            before=p.get("state") or "unknown"
            if before!="enabled":
                await req(token,"PATCH",f"/identity/conditionalAccess/policies/{p['id']}",{"state":"enabled"})
                changed.append((p["id"],name))
            chk=await req(token,"GET",f"/identity/conditionalAccess/policies/{p['id']}")
            if chk.get("state")!="enabled":
                raise HardenError(f"Verification failed for {name}: {chk.get('state')}")
            results.append({"item":name,"before":before,"after":"ENABLED","verified":"YES","reason":"Live Conditional Access enforcement"})

        az_before=await req(token,"GET","/policies/authorizationPolicy")
        await req(token,"PATCH","/policies/authorizationPolicy",{"allowedToUseSSPR":True})
        az=await req(token,"GET","/policies/authorizationPolicy")
        if not az.get("allowedToUseSSPR"):
            raise HardenError("Administrator SSPR verification failed")
        results.append({"item":"Administrator SSPR","before":str(az_before.get("allowedToUseSSPR")),"after":"ENABLED","verified":"YES","reason":"Identity hardening"})

        auth=await req(token,"GET","/policies/authenticationMethodsPolicy")
        old=((auth.get("registrationEnforcement") or {}).get("authenticationMethodsRegistrationCampaign") or {})
        campaign={"snoozeDurationInDays":1,"state":"enabled","excludeTargets":old.get("excludeTargets") or [],
                  "includeTargets":old.get("includeTargets") or [{"id":"all_users","targetType":"group","targetedAuthenticationMethod":"microsoftAuthenticator"}]}
        await req(token,"PATCH","/policies/authenticationMethodsPolicy",{"registrationEnforcement":{"authenticationMethodsRegistrationCampaign":campaign}})
        chk=await req(token,"GET","/policies/authenticationMethodsPolicy")
        state=(((chk.get("registrationEnforcement") or {}).get("authenticationMethodsRegistrationCampaign") or {}).get("state"))
        if state!="enabled":
            raise HardenError(f"Authenticator registration campaign verification failed: {state}")
        results.append({"item":"Authenticator registration campaign","before":old.get("state","unknown"),"after":"ENABLED","verified":"YES","reason":"Increase MFA registration coverage"})

        return {"results":results,"securityDefaultsMigrated":sd_was_enabled}
    except Exception as e:
        notes=await rollback(token,changed,sd_was_enabled)
        raise HardenError(str(e)+" | Automatic rollback: "+("; ".join(notes) if notes else "not required"))
