
from __future__ import annotations
from dataclasses import dataclass

@dataclass(frozen=True)
class Route:
    mode: str
    provider: str
    handler: str = ""
    safe_for_fix_all: bool = False
    label: str = "Review"
    reason: str = ""

def _text(control: dict) -> str:
    return " ".join(str(control.get(k) or "") for k in
                    ("title","controlName","description","remediation","service","controlCategory")).lower()

def _has(text: str, *terms: str) -> bool:
    return any(term in text for term in terms)

AUTO_RULES = [
    (lambda t: _has(t,"self service password reset","self-service password reset","sspr"),
     Route("AUTO","GRAPH","identity_sspr",True,"Fix now","Enable SSPR and verify the policy state.")),
    (lambda t: "microsoft authenticator" in t and _has(t,"registration","campaign","register"),
     Route("AUTO","GRAPH","authenticator_campaign",True,"Fix now","Enable the Microsoft Authenticator registration campaign.")),
    (lambda t: _has(t,"legacy authentication","basic authentication","legacy auth"),
     Route("AUTO","GRAPH","ca_block_legacy",True,"Fix now","Block legacy authentication with verified Conditional Access.")),
    (lambda t: _has(t,"multi-factor authentication","multifactor authentication","require mfa")
               and _has(t,"all users","for users","for all")
               and not _has(t,"phishing-resistant","authentication strength","sign-in frequency","browser session","administrator","admin"),
     Route("AUTO","GRAPH","ca_require_mfa",True,"Fix now","Require MFA for users with verified Conditional Access.")),
    (lambda t: _has(t,"laps","local admin password solution","local administrator password"),
     Route("AUTO","GRAPH","entra_laps_enable",True,"Fix now","Enable tenant-wide Windows LAPS and verify it.")),
    (lambda t: (("user consent" in t and "app" in t and _has(t,"not allowed","disable","disabled","do not allow"))
                or "users permission to user consent to app" in t),
     Route("AUTO","GRAPH","entra_disable_user_consent",True,"Fix now","Disable end-user app consent while preserving owned-resource grant policies.")),
    (lambda t: "risky app" in t and "consent" in t,
     Route("AUTO","GRAPH","entra_block_risky_consent",True,"Fix now","Disable user consent for risky apps.")),
    (lambda t: "msol" in t and _has(t,"powershell","legacy service endpoint"),
     Route("AUTO","GRAPH","entra_block_msol",True,"Fix now","Block the legacy MSOL PowerShell endpoint.")),
    (lambda t: _has(t,"register applications","create applications","app registrations") and _has(t,"users","default user"),
     Route("AUTO","GRAPH","entra_disable_user_app_registration",True,"Fix now","Prevent default users from creating app registrations.")),
    (lambda t: _has(t,"create security groups","security groups") and _has(t,"users","default user"),
     Route("AUTO","GRAPH","entra_disable_user_security_groups",True,"Fix now","Prevent default users from creating security groups.")),
    (lambda t: _has(t,"multi-factor","mfa") and _has(t,"join devices","register devices","device registration"),
     Route("AUTO","GRAPH","entra_device_join_mfa",True,"Fix now","Require MFA during Entra device registration/join.")),
    (lambda t: _has(t,"global administrator","global admin") and _has(t,"local administrator","local admin")
               and _has(t,"azure ad joined","entra joined","joined devices"),
     Route("AUTO","GRAPH","entra_join_remove_global_admins",True,"Fix now","Stop automatically adding Global Administrators to local Administrators on newly joined devices.")),
    (lambda t: _has(t,"guest invite","guest invitations") and _has(t,"admin","restricted"),
     Route("CONFIRM","GRAPH","entra_restrict_guest_invites",False,"Apply with confirmation","Limit guest invitations to administrators and Guest Inviters.")),
    (lambda t: _has(t,"company branding","organizational branding","sign-in branding","custom login","login screen"),
     Route("CONFIGURE","GRAPH","entra_branding",False,"Configure","Customer-specific branding values/assets must be supplied before deployment.")),
]

GUIDED_RULES = [
    (("clear text credentials","clear-text credentials","cleartext credentials"),
     Route("GUIDED","DEFENDER_IDENTITY",label="Guided remediation",reason="Identify affected identities and the LDAP/application source before enforcing stronger protocol controls.")),
    (("remove local admins on identity assets","local admins on identity assets","local administrators on identity"),
     Route("CONFIGURE","INTUNE_OR_ONPREM",label="Configure & fix",reason="Define approved local-admin exceptions and management path before removal.")),
    (("stale service account","stale service accounts"),
     Route("GUIDED","IDENTITY",label="Review affected accounts",reason="Verify service-account identity and dependencies before disablement.")),
    (("password protection","on-prem active directory password protection"),
     Route("GUIDED","ON_PREM_AD",label="Guided remediation",reason="Requires Entra Password Protection policy/agents in the customer's AD environment.")),
    (("krbtgt",),
     Route("GUIDED","ON_PREM_AD",label="Guided staged reset",reason="KRBTGT rotation is intentionally staged and must not be blindly executed from a cloud console.")),
    (("adminsdholder","admin sdholder"),
     Route("GUIDED","ON_PREM_AD",label="Guided remediation",reason="Requires Active Directory ACL analysis and confirmation of legitimate protected accounts.")),
    (("seamless sso",),
     Route("GUIDED","ON_PREM_AD",label="Guided remediation",reason="AZUREADSSOACC credential rotation is an on-premises identity operation.")),
    (("esc1","esc2","esc3","esc4","esc6","esc7","esc8","esc11","esc15","certificate template","certificate authority","adcs"),
     Route("GUIDED","ADCS",label="Guided remediation",reason="AD CS exposure requires certificate-template/CA changes in the customer's PKI.")),
    (("adfs","federation service"),
     Route("GUIDED","ADFS",label="Guided remediation",reason="Requires action on the customer's federation infrastructure.")),
    (("external forwarding","auto forwarding","automatic forwarding"),
     Route("GUIDED","EXCHANGE_ONLINE",label="Review & fix",reason="Mailbox rules can be remediated through Graph; tenant transport policy requires Exchange Online management.")),
    (("external sender","email banner","mail banner","disclaimer"),
     Route("CONFIGURE","EXCHANGE_ONLINE",label="Configure & deploy",reason="Tenant transport banners require Exchange Online transport-rule management and customer banner text.")),
    (("safe links",),
     Route("GUIDED","DEFENDER_OFFICE",label="Guided remediation",reason="Safe Links targeting and policy precedence need workload-aware configuration.")),
    (("safe attachments",),
     Route("GUIDED","DEFENDER_OFFICE",label="Guided remediation",reason="Safe Attachments targeting and policy precedence need workload-aware configuration.")),
    (("anti-phish","anti phishing","anti-phishing","impersonation"),
     Route("GUIDED","DEFENDER_OFFICE",label="Guided remediation",reason="Defender for Office anti-phishing policies need workload-specific targeting and exclusions.")),
    (("mailbox audit","mailbox auditing"),
     Route("GUIDED","EXCHANGE_ONLINE",label="Guided remediation",reason="Mailbox auditing is controlled by Exchange Online workload settings.")),
    (("attack surface reduction","asr rule"),
     Route("GUIDED","INTUNE",label="Guided remediation",reason="ASR policy needs assignment scope and exclusion review before deployment.")),
    (("bitlocker",),
     Route("GUIDED","INTUNE",label="Guided remediation",reason="BitLocker deployment requires assignment and recovery-key considerations.")),
    (("firewall",),
     Route("GUIDED","INTUNE",label="Guided remediation",reason="Endpoint firewall policy requires managed-device scope and exception review.")),
    (("defender antivirus","microsoft defender antivirus"),
     Route("GUIDED","INTUNE",label="Guided remediation",reason="Defender policy requires endpoint-management scope and conflict checks.")),
    (("local users and groups","local administrator","local admin"),
     Route("CONFIGURE","INTUNE",label="Configure & fix",reason="Define approved local administrators before enforcing group membership.")),
    (("device compliance","compliance policy"),
     Route("GUIDED","INTUNE",label="Guided remediation",reason="Compliance policy needs platform-specific thresholds and assignments.")),
    (("teams meeting","present in teams","admitted to teams","teams meetings"),
     Route("GUIDED","TEAMS",label="Guided remediation",reason="Teams meeting policy is workload-specific and may need assignment decisions.")),
    (("external access in teams","teams external access"),
     Route("GUIDED","TEAMS",label="Guided remediation",reason="Teams federation/external access has business collaboration impact.")),
    (("sharepoint","onedrive","public groups","external sharing"),
     Route("GUIDED","SHAREPOINT",label="Guided remediation",reason="Sharing policy must consider client collaboration requirements and site exceptions.")),
    (("linkedin account connections",),
     Route("GUIDED","ENTRA_ADMIN",label="Guided remediation",reason="This setting is not exposed through the same stable writable Graph path used by this app.")),
    (("third party integrated applications","third-party integrated applications"),
     Route("GUIDED","TENANT",label="Guided remediation",reason="Requires identifying the exact integration and approved business exceptions.")),
]

def route_control(control: dict, status: str | None = None) -> Route:
    if status == "COMPLETE":
        return Route("COMPLETE","NONE",label="Complete",reason="Microsoft reports this control as complete.")
    text=_text(control)
    for predicate,route in AUTO_RULES:
        try:
            if predicate(text): return route
        except Exception:
            pass
    for terms,route in GUIDED_RULES:
        if _has(text,*terms): return route
    service=str(control.get("service") or "").lower()
    category=str(control.get("controlCategory") or "").lower()
    if "exchange" in service: provider="EXCHANGE_ONLINE"
    elif "teams" in service: provider="TEAMS"
    elif "sharepoint" in service or "onedrive" in service: provider="SHAREPOINT"
    elif "defender for identity" in service: provider="DEFENDER_IDENTITY"
    elif "intune" in service or "endpoint" in service or "device" in category: provider="INTUNE"
    elif "azure ad" in service or "entra" in service or "identity" in category: provider="GRAPH"
    else: provider="MICROSOFT_365"
    return Route("GUIDED",provider,label="Guided remediation",
                 reason="Tracked by 365Security, but no safe generic one-click handler is available without customer-specific workload context.")

def public_dict(route: Route) -> dict:
    return {"mode":route.mode,"provider":route.provider,"handler":route.handler,
            "safe_for_fix_all":route.safe_for_fix_all,"label":route.label,"reason":route.reason}
