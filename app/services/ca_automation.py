import httpx

GRAPH = "https://graph.microsoft.com/v1.0"
AU_LOCATION_NAME = "MSA - Allowed Country - Australia"
POLICY_GEO = "MSA - GEO - Block Outside Australia"
POLICY_MFA = "MSA - MFA - Require MFA"
POLICY_LEGACY = "MSA - LEGACY - Block Legacy Authentication"

class GraphAutomationError(RuntimeError):
    pass

async def _request(token, method, path, json=None):
    headers={"Authorization":f"Bearer {token}","Content-Type":"application/json"}
    url=path if path.startswith("http") else GRAPH+path
    async with httpx.AsyncClient(timeout=40) as c:
        r=await c.request(method,url,headers=headers,json=json)
    if r.status_code >= 400:
        try: detail=r.json()
        except Exception: detail=r.text
        raise GraphAutomationError(f"{method} {path} failed ({r.status_code}): {detail}")
    return r.json() if r.content else {}

async def _get_all(token,path):
    out=[]; url=GRAPH+path
    while url:
        data=await _request(token,"GET",url)
        out.extend(data.get("value",[]))
        url=data.get("@odata.nextLink")
    return out

async def get_admin_user_ids(token):
    admin_ids=set(); method="directoryRoles"
    try:
        rows=await _get_all(token,"/roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal")
        for row in rows:
            p=row.get("principal") or {}
            typ=(p.get("@odata.type") or "").lower()
            if typ.endswith("user") and p.get("id"):
                admin_ids.add(p["id"])
        if rows: method="roleAssignmentScheduleInstances"
    except Exception:
        roles=await _get_all(token,"/directoryRoles?$expand=members")
        for role in roles:
            for m in role.get("members") or []:
                typ=(m.get("@odata.type") or "").lower()
                if (not typ or typ.endswith("user")) and m.get("id"):
                    admin_ids.add(m["id"])
    return sorted(admin_ids),method

async def ensure_australia_named_location(token):
    locations=await _get_all(token,"/identity/conditionalAccess/namedLocations")
    existing=next((x for x in locations if x.get("displayName")==AU_LOCATION_NAME),None)
    body={
      "@odata.type":"#microsoft.graph.countryNamedLocation",
      "displayName":AU_LOCATION_NAME,
      "countriesAndRegions":["AU"],
      "includeUnknownCountriesAndRegions":False
    }
    if existing:
        await _request(token,"PATCH",f"/identity/conditionalAccess/namedLocations/{existing['id']}",json=body)
        return existing["id"],"updated"
    created=await _request(token,"POST","/identity/conditionalAccess/namedLocations",json=body)
    return created["id"],"created"

def _users(admin_ids):
    return {"includeUsers":["All"],"excludeUsers":admin_ids,"includeGroups":[],"excludeGroups":[],"includeRoles":[],"excludeRoles":[]}

def _apps():
    return {"includeApplications":["All"],"excludeApplications":[]}

async def _upsert_policy(token,name,body):
    policies=await _get_all(token,"/identity/conditionalAccess/policies")
    existing=next((x for x in policies if x.get("displayName")==name),None)
    body["displayName"]=name
    body["state"]="enabledForReportingButNotEnforced"
    if existing:
        await _request(token,"PATCH",f"/identity/conditionalAccess/policies/{existing['id']}",json=body)
        return {"id":existing["id"],"name":name,"result":"updated","state":body["state"]}
    created=await _request(token,"POST","/identity/conditionalAccess/policies",json=body)
    return {"id":created["id"],"name":name,"result":"created","state":body["state"]}

async def stage_australia_baseline(token):
    admins,source=await get_admin_user_ids(token)
    loc_id,loc_result=await ensure_australia_named_location(token)

    geo={
      "conditions":{"users":_users(admins),"applications":_apps(),"clientAppTypes":["all"],
                    "locations":{"includeLocations":["All"],"excludeLocations":[loc_id]}},
      "grantControls":{"operator":"OR","builtInControls":["block"]}
    }
    mfa={
      "conditions":{"users":_users(admins),"applications":_apps(),"clientAppTypes":["all"]},
      "grantControls":{"operator":"OR","builtInControls":["mfa"]}
    }
    legacy={
      "conditions":{"users":_users(admins),"applications":_apps(),"clientAppTypes":["exchangeActiveSync","other"]},
      "grantControls":{"operator":"OR","builtInControls":["block"]}
    }

    results=[
      await _upsert_policy(token,POLICY_GEO,geo),
      await _upsert_policy(token,POLICY_MFA,mfa),
      await _upsert_policy(token,POLICY_LEGACY,legacy)
    ]
    return {
      "namedLocation":{"id":loc_id,"name":AU_LOCATION_NAME,"result":loc_result},
      "excludedAdminCount":len(admins),
      "adminDiscovery":source,
      "policies":results,
      "state":"REPORT_ONLY"
    }
