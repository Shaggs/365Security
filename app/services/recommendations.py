"""V20 Microsoft Secure Score classification. No dollar-cost model."""

RULES = {
    "mfa": dict(priority="QUICK WIN", effort="LOW", user_impact="MEDIUM", risk="HIGH",
        automatable=True, remediation_key="ca_require_mfa",
        rationale="MFA materially reduces account takeover risk.",
        implementation="Require MFA using the managed Conditional Access baseline and verify enforcement.",
        license_note="Microsoft Entra ID P1 or a Microsoft suite that includes Conditional Access."),
    "legacy": dict(priority="QUICK WIN", effort="LOW", user_impact="MEDIUM", risk="HIGH",
        automatable=True, remediation_key="ca_block_legacy",
        rationale="Legacy authentication can bypass modern authentication protections such as MFA.",
        implementation="Block legacy authentication with the managed Conditional Access baseline and verify enforcement.",
        license_note="Microsoft Entra ID P1 or a Microsoft suite that includes Conditional Access."),
    "sspr": dict(priority="QUICK WIN", effort="LOW", user_impact="LOW", risk="MEDIUM",
        automatable=True, remediation_key="identity_sspr",
        rationale="Self-service password reset reduces recovery delays and supports stronger identity controls.",
        implementation="Enable the supported SSPR authorization setting and verify the resulting policy state.",
        license_note="Capability varies by Microsoft Entra / Microsoft 365 licensing and tenant configuration."),
    "authenticator": dict(priority="QUICK WIN", effort="LOW", user_impact="LOW", risk="HIGH",
        automatable=True, remediation_key="authenticator_campaign",
        rationale="Increasing Microsoft Authenticator registration improves MFA coverage.",
        implementation="Enable the Microsoft Authenticator registration campaign and verify the resulting policy state.",
        license_note="Confirm authentication-method capability in the tenant."),
    "admin": dict(priority="RECOMMENDED", effort="MEDIUM", user_impact="LOW", risk="HIGH",
        automatable=False, remediation_key="",
        rationale="Excess or permanent privileged access increases blast radius.",
        implementation="Review privileged role assignments and remove unnecessary permanent access.",
        license_note="Advanced privileged identity features require appropriate Microsoft licensing."),
    "forward": dict(priority="QUICK WIN", effort="LOW", user_impact="LOW", risk="HIGH",
        automatable=False, remediation_key="",
        rationale="Unexpected external forwarding is commonly abused for data theft and persistence.",
        implementation="Review Exchange Online forwarding controls and legitimate business exceptions.",
        license_note="Typically available with Exchange Online; exact controls vary by licence."),
    "phish": dict(priority="QUICK WIN", effort="MEDIUM", user_impact="LOW", risk="HIGH",
        automatable=False, remediation_key="",
        rationale="Anti-phishing and impersonation protections reduce credential theft and business email compromise risk.",
        implementation="Review and tune Microsoft Defender for Office 365 anti-phishing and impersonation controls.",
        license_note="Microsoft Defender for Office 365 features require appropriate licensing."),
    "audit": dict(priority="QUICK WIN", effort="LOW", user_impact="NONE", risk="MEDIUM",
        automatable=False, remediation_key="",
        rationale="Auditing improves detection, investigation and accountability.",
        implementation="Confirm unified audit and workload auditing coverage and retention.",
        license_note="Advanced audit and extended retention vary by licence."),
}

def _text(control):
    return " ".join(str(control.get(k) or "") for k in
        ("title", "controlName", "remediation", "description")).lower()

def classify(control: dict) -> dict:
    text = _text(control)
    match = None
    if "self-service password reset" in text or "self service password reset" in text or "sspr" in text:
        match = "sspr"
    elif "authenticator" in text and ("registration" in text or "campaign" in text):
        match = "authenticator"
    elif "multi-factor" in text or "multifactor" in text or "mfa" in text:
        match = "mfa"
    elif "legacy" in text or "basic authentication" in text:
        match = "legacy"
    elif "administrator" in text or "admin" in text or "privileged" in text:
        match = "admin"
    elif "forward" in text:
        match = "forward"
    elif "phish" in text or "impersonat" in text:
        match = "phish"
    elif "audit" in text:
        match = "audit"

    base = dict(
        priority="RECOMMENDED", cost_band="",
        effort=str(control.get("implementationCost") or "MEDIUM").upper(),
        user_impact=str(control.get("userImpact") or "REVIEW").upper(),
        risk="MEDIUM", automatable=False, remediation_key="",
        rationale=control.get("userImpact") or "Microsoft Secure Score improvement action.",
        implementation=control.get("remediation") or "Review Microsoft's recommended action and validate it against the tenant.",
        license_note="Confirm the tenant's Microsoft licensing and service applicability before implementation.",
    )
    if match:
        base.update(RULES[match])
    return base
