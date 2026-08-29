import httpx
from datetime import datetime, timezone, timedelta

GRAPH = "https://graph.microsoft.com/v1.0"

HIGH_RISK_SCOPES = {
    "Directory.ReadWrite.All",
    "RoleManagement.ReadWrite.Directory",
    "Application.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.All",
    "User.ReadWrite.All",
    "Group.ReadWrite.All",
    "GroupMember.ReadWrite.All",
    "Sites.FullControl.All",
    "Sites.Manage.All",
    "Files.ReadWrite.All",
    "Mail.ReadWrite",
    "Mail.Send",
}


async def _request(token, method, path, json=None, params=None):
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    url = path if path.startswith("http") else GRAPH + path
    async with httpx.AsyncClient(timeout=45) as c:
        r = await c.request(method, url, headers=headers, json=json, params=params)

    if r.status_code >= 400:
        try:
            detail = r.json()
        except Exception:
            detail = r.text
        raise RuntimeError(f"{method} {path} failed ({r.status_code}): {detail}")

    return r.json() if r.content else {}


async def _all(token, path, params=None):
    out = []
    url = GRAPH + path

    while url:
        data = await _request(token, "GET", url, params=params)
        out.extend(data.get("value", []))
        url = data.get("@odata.nextLink")
        params = None

    return out


async def exchange_forwarding_inventory(token):
    users = await _all(
        token,
        "/users",
        {
            "$select": "id,displayName,userPrincipalName,accountEnabled",
            "$top": "100",
        },
    )

    rows = []

    for u in users[:100]:
        if u.get("accountEnabled") is False:
            continue

        try:
            rules = await _all(
                token,
                f"/users/{u['id']}/mailFolders/inbox/messageRules",
            )
        except Exception:
            continue

        for rule in rules:
            actions = rule.get("actions") or {}

            forward_to = actions.get("forwardTo") or []
            redirect_to = actions.get("redirectTo") or []
            attach_to = actions.get("forwardAsAttachmentTo") or []

            recipients = []

            for item in forward_to + redirect_to + attach_to:
                addr = ((item.get("emailAddress") or {}).get("address"))
                if addr:
                    recipients.append(addr)

            if not recipients:
                continue

            external = [
                x for x in recipients
                if "@" in x
                and not x.lower().endswith(
                    "@" + (u.get("userPrincipalName") or "").split("@")[-1].lower()
                )
            ]

            rows.append({
                "user_id": u.get("id"),
                "user": u.get("userPrincipalName") or u.get("displayName"),
                "rule_id": rule.get("id"),
                "rule": rule.get("displayName") or "(Unnamed rule)",
                "enabled": rule.get("isEnabled") is not False,
                "recipients": recipients,
                "external_recipients": external,
                "risk": "HIGH" if external else "MEDIUM",
            })

    return rows


async def intune_risk_inventory(token):
    devices = await _all(
        token,
        "/deviceManagement/managedDevices",
        {
            "$select": "id,deviceName,userPrincipalName,operatingSystem,osVersion,"
                       "complianceState,lastSyncDateTime,managedDeviceOwnerType",
            "$top": "999",
        },
    )

    cutoff = datetime.now(timezone.utc) - timedelta(days=30)
    rows = []

    for d in devices:
        stale = False

        try:
            dt = datetime.fromisoformat(
                (d.get("lastSyncDateTime") or "").replace("Z", "+00:00")
            )
            stale = dt < cutoff
        except Exception:
            pass

        compliance = (d.get("complianceState") or "unknown").lower()
        noncompliant = compliance not in ("compliant", "unknown")

        if not stale and not noncompliant:
            continue

        rows.append({
            "id": d.get("id"),
            "device": d.get("deviceName") or "(Unnamed device)",
            "user": d.get("userPrincipalName") or "",
            "os": " ".join(
                x for x in [d.get("operatingSystem"), d.get("osVersion")] if x
            ),
            "compliance": compliance,
            "stale": stale,
            "last_sync": d.get("lastSyncDateTime") or "Unknown",
            "risk": "HIGH" if noncompliant else "MEDIUM",
        })

    return rows


async def oauth_risk_inventory(token):
    service_principals = await _all(
        token,
        "/servicePrincipals",
        {"$select": "id,displayName,appId", "$top": "999"},
    )

    sp_by_id = {
        x.get("id"): x
        for x in service_principals
        if x.get("id")
    }

    grants = await _all(
        token,
        "/oauth2PermissionGrants",
        {"$top": "999"},
    )

    rows = []

    for g in grants:
        scopes = set((g.get("scope") or "").split())
        risky = sorted(scopes.intersection(HIGH_RISK_SCOPES))

        if not risky:
            continue

        client = sp_by_id.get(g.get("clientId"), {})

        rows.append({
            "grant_id": g.get("id"),
            "app": client.get("displayName") or g.get("clientId") or "Unknown app",
            "app_id": client.get("appId") or "",
            "consent_type": g.get("consentType") or "Unknown",
            "principal_id": g.get("principalId"),
            "scopes": sorted(scopes),
            "risky_scopes": risky,
            "risk": "HIGH",
        })

    rows.sort(key=lambda x: (-len(x["risky_scopes"]), x["app"].lower()))
    return rows


async def sharepoint_inventory(token):
    sites = await _all(
        token,
        "/sites",
        {"search": "*"},
    )

    rows = []

    for s in sites:
        rows.append({
            "id": s.get("id"),
            "name": s.get("displayName") or s.get("name") or "(Unnamed site)",
            "url": s.get("webUrl") or "",
        })

    rows.sort(key=lambda x: x["name"].lower())
    return rows


async def action_center_inventory(token):
    result = {
        "exchange": [],
        "intune": [],
        "oauth": [],
        "sharepoint": [],
        "errors": {},
    }

    for key, fn in [
        ("exchange", exchange_forwarding_inventory),
        ("intune", intune_risk_inventory),
        ("oauth", oauth_risk_inventory),
        ("sharepoint", sharepoint_inventory),
    ]:
        try:
            result[key] = await fn(token)
        except Exception as e:
            result["errors"][key] = str(e)

    return result


async def disable_exchange_rule(token, user_id, rule_id):
    await _request(
        token,
        "PATCH",
        f"/users/{user_id}/mailFolders/inbox/messageRules/{rule_id}",
        json={"isEnabled": False},
    )

    check = await _request(
        token,
        "GET",
        f"/users/{user_id}/mailFolders/inbox/messageRules/{rule_id}",
    )

    return {
        "rule_id": rule_id,
        "name": check.get("displayName") or "(Unnamed rule)",
        "enabled": check.get("isEnabled") is not False,
    }
