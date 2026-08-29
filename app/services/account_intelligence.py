import httpx
GRAPH="https://graph.microsoft.com/v1.0"

async def _all(token,path,params=None):
    headers={"Authorization":f"Bearer {token}"}
    url=GRAPH+path; out=[]
    async with httpx.AsyncClient(timeout=30) as c:
        while url:
            r=await c.get(url,headers=headers,params=params); r.raise_for_status()
            j=r.json(); out += j.get("value",[])
            url=j.get("@odata.nextLink"); params=None
    return out

async def account_inventory(token):
    users=await _all(token,"/users",{"$select":"id,displayName,userPrincipalName,accountEnabled,userType,assignedLicenses"})
    privileged=set()
    try:
        roles=await _all(token,"/directoryRoles",{"$select":"id"})
        for role in roles:
            members=await _all(token,f"/directoryRoles/{role['id']}/members",{"$select":"id"})
            privileged.update(x.get("id") for x in members if x.get("id"))
    except Exception: pass

    regs={}
    try:
        rr=await _all(token,"/reports/authenticationMethods/userRegistrationDetails",
                      {"$select":"id,userPrincipalName,isMfaRegistered,isMfaCapable"})
        regs={x.get("id"):x for x in rr if x.get("id")}
    except Exception: pass

    rows=[]
    for u in users:
        guest=u.get("userType")=="Guest"; enabled=u.get("accountEnabled") is not False
        licensed=bool(u.get("assignedLicenses"))
        cls="Guest" if guest else ("Blocked / retained" if not enabled else ("Active licensed" if licensed else "Active unlicensed"))
        reg=regs.get(u.get("id"),{})
        rows.append({"id":u.get("id"),"name":u.get("displayName") or "(No display name)",
          "upn":u.get("userPrincipalName") or "","enabled":enabled,"licensed":licensed,
          "guest":guest,"privileged":u.get("id") in privileged,
          "mfa_registered":reg.get("isMfaRegistered"),"mfa_capable":reg.get("isMfaCapable"),
          "classification":cls})
    return rows
