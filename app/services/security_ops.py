import httpx
from datetime import datetime, timezone, timedelta

GRAPH="https://graph.microsoft.com/v1.0"

async def _get(token,path):
    async with httpx.AsyncClient(timeout=45) as c:
        r=await c.get(GRAPH+path,headers={"Authorization":f"Bearer {token}"})
    if r.status_code>=400:
        return {"_error":f"{r.status_code}: {r.text[:300]}"}
    return r.json()

async def posture(token):
    out={"exchange":{},"sharepoint":{},"intune":{},"oauth":{}}

    # Exchange: Graph-visible forwarding rules. Tenant-wide outbound-spam
    # forwarding controls require Exchange/Defender management surfaces, so
    # this module reports mailbox rule exposure without pretending to set them.
    users=await _get(token,"/users?$select=id,userPrincipalName,accountEnabled&$top=100")
    forwarding=[]
    checked=0
    if "_error" not in users:
        for u in users.get("value",[])[:50]:
            if not u.get("accountEnabled"): continue
            rules=await _get(token,f"/users/{u['id']}/mailFolders/inbox/messageRules")
            if "_error" in rules: continue
            checked+=1
            for rule in rules.get("value",[]):
                actions=rule.get("actions") or {}
                if actions.get("forwardTo") or actions.get("redirectTo") or actions.get("forwardAsAttachmentTo"):
                    forwarding.append({"user":u.get("userPrincipalName"),"rule":rule.get("displayName")})
    out["exchange"]={"mailboxesChecked":checked,"forwardingRules":forwarding}

    # SharePoint: root/site inventory via supported site APIs.
    root=await _get(token,"/sites/root")
    sites=await _get(token,"/sites?search=*")
    out["sharepoint"]={
        "root": None if "_error" in root else root.get("webUrl"),
        "siteCount": 0 if "_error" in sites else len(sites.get("value",[])),
        "error": sites.get("_error") if isinstance(sites,dict) else None
    }

    # Intune: v1.0 managed device posture.
    dev=await _get(token,"/deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,osVersion,complianceState,lastSyncDateTime&$top=999")
    if "_error" in dev:
        out["intune"]={"available":False,"error":dev["_error"],"total":0,"noncompliant":0,"stale":0}
    else:
        vals=dev.get("value",[])
        stale=0
        cutoff=datetime.now(timezone.utc)-timedelta(days=30)
        for d in vals:
            try:
                dt=datetime.fromisoformat((d.get("lastSyncDateTime") or "").replace("Z","+00:00"))
                if dt<cutoff: stale+=1
            except Exception: pass
        out["intune"]={"available":True,"total":len(vals),
                       "noncompliant":sum(1 for d in vals if d.get("complianceState") not in ("compliant","unknown")),
                       "stale":stale}

    # OAuth/app consent: inventory delegated grants and application role grants.
    grants=await _get(token,"/oauth2PermissionGrants?$top=999")
    sps=await _get(token,"/servicePrincipals?$select=id,displayName,appId,appRoleAssignments&$expand=appRoleAssignments&$top=999")
    out["oauth"]={
        "delegatedGrantCount":0 if "_error" in grants else len(grants.get("value",[])),
        "servicePrincipalCount":0 if "_error" in sps else len(sps.get("value",[])),
        "applicationPermissionAssignments":0 if "_error" in sps else sum(len(x.get("appRoleAssignments") or []) for x in sps.get("value",[])),
        "error":grants.get("_error") if isinstance(grants,dict) else None
    }
    return out
