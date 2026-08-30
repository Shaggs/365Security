def _values(r):
    return r.get("value") or [] if isinstance(r, dict) else []


async def _safe_get(g, endpoint):
    try:
        r = await g.get(endpoint)
        return r if isinstance(r, dict) else {}
    except Exception as e:
        return {"_error": str(e), "value": []}


def _build_quick_wins(result):
    wins = []
    users = result.get("users", {})
    auth = result.get("authentication", {})
    ca = result.get("conditionalAccess", {})
    devices = result.get("devices", {})
    privileged = result.get("privileged", {})

    mfa = auth.get("mfaPercent")
    if mfa is not None and mfa < 95:
        wins.append({
            "key": "mfa_coverage",
            "title": "Increase MFA registration coverage",
            "severity": "HIGH",
            "license": "$0 / existing licence",
            "effort": "LOW",
            "category": "Identity",
            "detail": f"MFA registration is {mfa}%. Target at least 95% and review any exceptions.",
            "action": "Review unregistered users and require MFA using appropriate tenant controls.",
        })

    if ca.get("available") and ca.get("enabled", 0) == 0:
        wins.append({
            "key": "conditional_access",
            "title": "Implement baseline Conditional Access",
            "severity": "HIGH",
            "license": "Existing eligible licence",
            "effort": "MEDIUM",
            "category": "Identity",
            "detail": "No enabled Conditional Access policies were detected.",
            "action": "Start with report-only baseline policies, exclude tested emergency access accounts, validate, then enforce.",
        })

    if privileged.get("blockedAccounts", 0) > 0:
        n = privileged.get("blockedAccounts", 0)
        wins.append({
            "key": "blocked_privileged",
            "title": "Remove admin roles from blocked accounts",
            "severity": "HIGH",
            "license": "$0",
            "effort": "LOW",
            "category": "Privileged Access",
            "detail": f"{n} blocked account(s) still hold detected directory roles.",
            "action": "Review and remove unnecessary privileged role assignments.",
        })

    if users.get("blockedLicensed", 0) > 0:
        n = users.get("blockedLicensed", 0)
        wins.append({
            "key": "blocked_licensed",
            "title": "Review licences on blocked retained accounts",
            "severity": "MEDIUM",
            "license": "Potential saving",
            "effort": "LOW",
            "category": "Licensing",
            "detail": f"{n} blocked retained account(s) still have licences assigned.",
            "action": "Confirm mailbox conversion/retention requirements and remove licences that are no longer required.",
        })

    if users.get("activeUnlicensed", 0) > 0:
        n = users.get("activeUnlicensed", 0)
        wins.append({
            "key": "active_unlicensed",
            "title": "Review sign-in-enabled unlicensed accounts",
            "severity": "MEDIUM",
            "license": "$0 review",
            "effort": "LOW",
            "category": "Identity",
            "detail": f"{n} sign-in-enabled member account(s) have no assigned licence. Some may be deliberate admin/service accounts.",
            "action": "Classify each account as normal user, admin-only, service account or other exception; block sign-in where interactive access is not required.",
        })

    total_devices = devices.get("total", 0)
    managed = devices.get("managed", 0)
    if devices.get("available") and total_devices:
        pct = round((managed / total_devices) * 100, 1)
        if pct < 90:
            wins.append({
                "key": "managed_devices",
                "title": "Improve managed device coverage",
                "severity": "MEDIUM",
                "license": "Existing Intune licence if available",
                "effort": "MEDIUM",
                "category": "Devices",
                "detail": f"{managed} of {total_devices} directory devices report as managed ({pct}%).",
                "action": "Identify unmanaged endpoints and enrol supported corporate devices into Intune or the approved management platform.",
            })

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    wins.sort(key=lambda x: (order.get(x["severity"], 9), x["effort"], x["title"]))
    return wins


async def collect_tenant_intelligence(g):
    ur = await _safe_get(
        g,
        "/users?$select=id,displayName,userPrincipalName,accountEnabled,"
        "userType,assignedLicenses&$top=999"
    )
    users = _values(ur)

    members = [u for u in users if (u.get("userType") or "Member") == "Member"]
    guests = [u for u in users if u.get("userType") == "Guest"]
    active = [u for u in members if u.get("accountEnabled") is not False]
    blocked = [u for u in members if u.get("accountEnabled") is False]

    active_licensed = [u for u in active if u.get("assignedLicenses")]
    active_unlicensed = [u for u in active if not u.get("assignedLicenses")]
    blocked_licensed = [u for u in blocked if u.get("assignedLicenses")]
    blocked_unlicensed = [u for u in blocked if not u.get("assignedLicenses")]

    sr = await _safe_get(g, "/subscribedSkus")
    skus = []
    for s in _values(sr):
        prepaid = s.get("prepaidUnits") or {}
        skus.append({
            "skuPartNumber": s.get("skuPartNumber") or "Unknown",
            "enabled": prepaid.get("enabled") or 0,
            "consumed": s.get("consumedUnits") or 0,
        })

    cr = await _safe_get(g, "/identity/conditionalAccess/policies")
    ca = _values(cr)
    ca_enabled = [p for p in ca if p.get("state") == "enabled"]
    ca_report = [p for p in ca if p.get("state") == "enabledForReportingButNotEnforced"]
    ca_disabled = [p for p in ca if p.get("state") == "disabled"]

    rr = await _safe_get(g, "/directoryRoles?$expand=members")
    roles = _values(rr)
    privileged_ids = set()
    privileged_roles = []

    for role in roles:
        ids = [m.get("id") for m in (role.get("members") or []) if m.get("id")]
        privileged_ids.update(ids)
        if ids:
            privileged_roles.append({
                "name": role.get("displayName") or "Directory role",
                "memberCount": len(ids),
            })

    by_id = {u.get("id"): u for u in users if u.get("id")}
    blocked_privileged = [
        by_id[i] for i in privileged_ids
        if i in by_id and by_id[i].get("accountEnabled") is False
    ]
    active_privileged = [
        by_id[i] for i in privileged_ids
        if i in by_id and by_id[i].get("accountEnabled") is not False
    ]

    dr = await _safe_get(
        g,
        "/devices?$select=id,displayName,accountEnabled,operatingSystem,"
        "trustType,isCompliant,isManaged&$top=999"
    )
    devices = [d for d in _values(dr) if d.get("accountEnabled") is not False]
    managed = [d for d in devices if d.get("isManaged") is True]
    compliant = [d for d in devices if d.get("isCompliant") is True]

    ar = await _safe_get(
        g,
        "/reports/authenticationMethods/userRegistrationDetails?$top=999"
    )
    auth = _values(ar)
    auth_available = "_error" not in ar
    mfa_registered = sum(1 for x in auth if x.get("isMfaRegistered") is True)
    mfa_capable = sum(1 for x in auth if x.get("isMfaCapable") is True)
    mfa_percent = round(mfa_registered / len(auth) * 100, 1) if auth else None

    checks = []

    def add(key, label, status, weight, detail, actionable=False,
            automation="REVIEW", remediation_key=""):
        checks.append({
            "key": key,
            "label": label,
            "status": status,
            "weight": weight,
            "detail": detail,
            "actionable": actionable,
            "automation": automation,
            "remediation_key": remediation_key,
        })

    if active:
        add("active_users", "Active member users", "PASS", 10,
            f"{len(active)} sign-in-enabled member accounts detected.")
    else:
        add("active_users", "Active member users", "UNKNOWN", 0,
            "No sign-in-enabled member accounts detected.")

    if active:
        pct = len(active_licensed) / len(active) * 100
        status = "PASS" if not active_unlicensed else ("REVIEW" if pct >= 80 else "FAIL")
        add(
            "active_licensing",
            "Active-user licensing",
            status,
            10,
            f"{len(active_licensed)} of {len(active)} sign-in-enabled members are licensed; "
            f"{len(active_unlicensed)} active accounts are unlicensed. "
            "Blocked retained accounts are excluded.",
            status != "PASS",
        )

    if blocked_licensed:
        add(
            "blocked_licensed",
            "Blocked users retaining licences",
            "REVIEW",
            5,
            f"{len(blocked_licensed)} blocked member accounts still have licences. "
            "Review whether licences are required after mailbox conversion.",
            True,
        )
    else:
        add(
            "blocked_licensed",
            "Blocked users retaining licences",
            "PASS",
            5,
            f"{len(blocked)} blocked retained member accounts detected; none retain licences.",
        )

    if blocked_privileged:
        add(
            "blocked_privileged",
            "Blocked accounts with admin roles",
            "FAIL",
            15,
            f"{len(blocked_privileged)} blocked accounts still hold directory roles. "
            "Remove unnecessary privileged role assignments.",
            True,
        )
    else:
        add(
            "blocked_privileged",
            "Blocked accounts with admin roles",
            "PASS",
            15,
            "No blocked member accounts hold detected directory roles.",
        )

    if not auth_available:
        add(
            "mfa",
            "MFA registration",
            "UNKNOWN",
            0,
            "Authentication registration data is unavailable. "
            "Reconnect after AuditLog.Read.All and Reports.Read.All admin consent.",
        )
    elif not auth:
        add("mfa", "MFA registration", "UNKNOWN", 0,
            "Microsoft returned no authentication registration records.")
    else:
        status = "PASS" if mfa_percent >= 95 else ("REVIEW" if mfa_percent >= 80 else "FAIL")
        add(
            "mfa",
            "MFA registration",
            status,
            25,
            f"{mfa_registered} of {len(auth)} reported identities are registered for MFA "
            f"({mfa_percent}%).",
            status != "PASS",
            "GUIDED" if status != "PASS" else "NONE",
            "authenticator_campaign" if status != "PASS" else "",
        )

    if "_error" in cr:
        add("ca", "Conditional Access", "UNKNOWN", 0,
            "Conditional Access could not be read.")
    elif ca_enabled:
        add(
            "ca",
            "Conditional Access",
            "PASS",
            20,
            f"{len(ca_enabled)} enabled and {len(ca_report)} report-only policies detected.",
        )
    else:
        add(
            "ca",
            "Conditional Access",
            "FAIL",
            20,
            "No enabled Conditional Access policies detected.",
            True,
            "SAFE",
            "baseline_harden",
        )

    if "_error" in dr:
        add("devices", "Managed device coverage", "UNKNOWN", 0,
            "Directory device information could not be read.")
    elif not devices:
        add("devices", "Managed device coverage", "UNKNOWN", 0,
            "No enabled Entra ID devices detected.")
    else:
        pct = round(len(managed) / len(devices) * 100, 1)
        status = "PASS" if pct >= 90 else ("REVIEW" if pct >= 60 else "FAIL")
        add(
            "devices",
            "Managed device coverage",
            status,
            10,
            f"{len(managed)} of {len(devices)} directory devices report as managed ({pct}%).",
            status != "PASS",
        )

    factor = {"PASS": 1.0, "REVIEW": 0.5, "FAIL": 0.0}
    possible = sum(float(c["weight"]) for c in checks if c["status"] != "UNKNOWN")
    earned = sum(
        float(c["weight"]) * factor.get(c["status"], 0)
        for c in checks if c["status"] != "UNKNOWN"
    )
    readiness = round(earned / possible * 100, 1) if possible else None
    safe_extra = sum(
        float(c["weight"]) * (1.0 - factor.get(c["status"], 0))
        for c in checks
        if c["status"] != "UNKNOWN"
        and c.get("automation") == "SAFE"
        and c.get("remediation_key")
    )
    safe_potential = round(min(100.0, (earned + safe_extra) / possible * 100), 1) if possible else None
    safe_gain = round(max(0.0, safe_potential - readiness), 1) if readiness is not None and safe_potential is not None else 0.0

    if not active:
        maturity = "INSUFFICIENT DATA"
    elif readiness is None:
        maturity = "UNKNOWN"
    elif readiness >= 85:
        maturity = "STRONG"
    elif readiness >= 70:
        maturity = "GOOD"
    elif readiness >= 50:
        maturity = "NEEDS IMPROVEMENT"
    else:
        maturity = "HIGH PRIORITY"

    result = {
        "users": {
            "total": len(users),
            "members": len(members),
            "enabledMembers": len(active),
            "licensedMembers": len(active_licensed),
            "activeUnlicensed": len(active_unlicensed),
            "blockedMembers": len(blocked),
            "blockedLicensed": len(blocked_licensed),
            "blockedUnlicensed": len(blocked_unlicensed),
            "guests": len(guests),
        },
        "licensing": {"skus": skus},
        "conditionalAccess": {
            "total": len(ca),
            "enabled": len(ca_enabled),
            "reportOnly": len(ca_report),
            "disabled": len(ca_disabled),
            "available": "_error" not in cr,
        },
        "privileged": {
            "uniqueAccounts": len(privileged_ids),
            "activeAccounts": len(active_privileged),
            "blockedAccounts": len(blocked_privileged),
            "roles": privileged_roles,
            "available": "_error" not in rr,
        },
        "devices": {
            "total": len(devices),
            "managed": len(managed),
            "compliant": len(compliant),
            "available": "_error" not in dr,
        },
        "authentication": {
            "available": auth_available,
            "records": len(auth),
            "mfaRegistered": mfa_registered,
            "mfaCapable": mfa_capable,
            "mfaPercent": mfa_percent,
        },
        "readiness": {
            "score": readiness,
            "maturity": maturity,
            "checks": checks,
            "safePotentialScore": safe_potential,
            "safePotentialGain": safe_gain,
            "safeFixCount": sum(1 for c in checks if c.get("automation") == "SAFE" and c.get("status") != "PASS"),
            "guidedCount": sum(1 for c in checks if c.get("automation") == "GUIDED" and c.get("status") != "PASS"),
            "disclaimer": "Security Readiness is a verified advisory metric generated by M365 Security Advisor. It only moves after a fresh scan verifies the required state. It is separate from Microsoft Secure Score.",
        },
        "offboarding": {
            "blockedRetained": len(blocked),
            "blockedUnlicensed": len(blocked_unlicensed),
            "blockedLicensed": len(blocked_licensed),
            "blockedPrivileged": len(blocked_privileged),
            "note": "Blocked retained accounts are not penalised for being unlicensed. Shared-mailbox conversion is not assumed because this directory dataset cannot reliably verify Exchange mailbox type.",
        },
        "accountClassification": {
            "activeLicensed": len(active_licensed),
            "activeUnlicensed": len(active_unlicensed),
            "blockedRetained": len(blocked),
            "blockedLicensed": len(blocked_licensed),
            "blockedUnlicensed": len(blocked_unlicensed),
            "guests": len(guests),
            "privilegedTotal": len(privileged_ids),
            "privilegedActive": len(active_privileged),
            "privilegedBlocked": len(blocked_privileged),
        },
        "errors": {
            "users": ur.get("_error"),
            "licensing": sr.get("_error"),
            "conditionalAccess": cr.get("_error"),
            "roles": rr.get("_error"),
            "devices": dr.get("_error"),
            "authentication": ar.get("_error"),
        },
    }

    result["quickWins"] = _build_quick_wins(result)
    result["quickWinCount"] = len(result["quickWins"])
    return result
