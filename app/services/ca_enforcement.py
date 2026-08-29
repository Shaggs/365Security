import httpx

GRAPH = "https://graph.microsoft.com/v1.0"
POLICY_NAMES = [
    "MSA - GEO - Block Outside Australia",
    "MSA - MFA - Require MFA",
    "MSA - LEGACY - Block Legacy Authentication",
]

class EnforcementError(RuntimeError):
    pass

async def _request(token, method, path, json=None):
    headers={"Authorization":f"Bearer {token}","Content-Type":"application/json"}
    url=path if path.startswith("http") else GRAPH+path
    async with httpx.AsyncClient(timeout=40) as c:
        r=await c.request(method,url,headers=headers,json=json)
    if r.status_code >= 400:
        try: detail=r.json()
        except Exception: detail=r.text
        raise EnforcementError(f"{method} {path} failed ({r.status_code}): {detail}")
    return r.json() if r.content else {}

async def _policies(token):
    return (await _request(token,"GET","/identity/conditionalAccess/policies")).get("value",[])

async def get_baseline_status(token):
    policies=await _policies(token)
    found={p.get("displayName"):p for p in policies if p.get("displayName") in POLICY_NAMES}
    rows=[]
    for name in POLICY_NAMES:
        p=found.get(name)
        if not p:
            rows.append({"name":name,"present":False,"id":None,"state":"MISSING","excludedAdmins":0})
            continue
        users=((p.get("conditions") or {}).get("users") or {})
        rows.append({"name":name,"present":True,"id":p.get("id"),"state":p.get("state"),
                     "excludedAdmins":len(users.get("excludeUsers") or [])})
    return rows

async def enforce_baseline(token):
    status=await get_baseline_status(token)
    missing=[x["name"] for x in status if not x["present"]]
    if missing:
        raise EnforcementError("Missing staged policies: "+", ".join(missing))
    noex=[x["name"] for x in status if x["excludedAdmins"] < 1]
    if noex:
        raise EnforcementError("Admin exclusions not detected on: "+", ".join(noex))
    bad=[x["name"] for x in status if x["state"] not in ("enabledForReportingButNotEnforced","enabled")]
    if bad:
        raise EnforcementError("Unsupported policy state on: "+", ".join(bad))
    results=[]
    for row in status:
        if row["state"]!="enabled":
            await _request(token,"PATCH",f"/identity/conditionalAccess/policies/{row['id']}",json={"state":"enabled"})
            result="enabled"
        else:
            result="already enabled"
        results.append({**row,"result":result,"newState":"enabled"})
    return results

async def disable_baseline(token):
    status=await get_baseline_status(token)
    results=[]
    for row in status:
        if not row["present"]:
            continue
        if row["state"]!="disabled":
            await _request(token,"PATCH",f"/identity/conditionalAccess/policies/{row['id']}",json={"state":"disabled"})
            result="disabled"
        else:
            result="already disabled"
        results.append({**row,"result":result,"newState":"disabled"})
    return results
