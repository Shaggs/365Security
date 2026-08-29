# Opinionated MSP prioritisation. Secure Score remains Microsoft's metric; these fields are our advisory overlay.
RULES = {
    "MFA": dict(priority="QUICK WIN", cost_band="$0 / existing licence", effort="LOW", user_impact="MEDIUM", risk="HIGH", automatable=True, remediation_key="ca_require_mfa", rationale="MFA materially reduces account takeover risk.", implementation="Create a Conditional Access MFA policy in report-only first, validate exclusions/break-glass accounts, then enable.", license_note="Conditional Access normally requires Microsoft Entra ID P1 or a suite that includes it."),
    "legacy": dict(priority="QUICK WIN", cost_band="$0 / existing licence", effort="LOW", user_impact="MEDIUM", risk="HIGH", automatable=True, remediation_key="ca_block_legacy", rationale="Legacy authentication bypasses modern authentication protections such as MFA.", implementation="Create a report-only Conditional Access policy blocking legacy authentication, validate sign-ins, then enable.", license_note="Conditional Access licensing applies."),
    "admin": dict(priority="RECOMMENDED", cost_band="$0", effort="LOW", user_impact="LOW", risk="HIGH", automatable=False, remediation_key="", rationale="Excess privileged accounts increase blast radius.", implementation="Review permanent privileged role assignments and remove unnecessary access.", license_note="No additional licence for the review itself."),
    "forward": dict(priority="QUICK WIN", cost_band="$0", effort="LOW", user_impact="LOW", risk="HIGH", automatable=False, remediation_key="", rationale="Automatic external forwarding is commonly abused for data theft and persistence.", implementation="Review Exchange outbound spam/forwarding controls and legitimate business exceptions.", license_note="Typically available with existing Exchange Online."),
    "phish": dict(priority="QUICK WIN", cost_band="existing licence", effort="LOW", user_impact="LOW", risk="HIGH", automatable=False, remediation_key="", rationale="Anti-phishing protections reduce impersonation and credential theft.", implementation="Tune Microsoft Defender for Office 365 anti-phishing and impersonation settings where licensed.", license_note="Features vary by Exchange/Defender licensing."),
    "audit": dict(priority="QUICK WIN", cost_band="$0 / existing licence", effort="LOW", user_impact="NONE", risk="MEDIUM", automatable=False, remediation_key="", rationale="Auditing improves detection, investigation and accountability.", implementation="Confirm unified audit and workload auditing coverage.", license_note="Retention and advanced audit features vary by licence."),
}

def classify(control: dict) -> dict:
    title = (control.get("title") or "").lower()
    match = None
    if "multi-factor" in title or "multifactor" in title or "mfa" in title: match = "MFA"
    elif "legacy" in title or "basic authentication" in title: match = "legacy"
    elif "administrator" in title or "admin" in title or "privileged" in title: match = "admin"
    elif "forward" in title: match = "forward"
    elif "phish" in title or "impersonat" in title: match = "phish"
    elif "audit" in title: match = "audit"
    base = dict(priority="RECOMMENDED", cost_band="Review", effort="MEDIUM", user_impact="REVIEW", risk="MEDIUM", automatable=False, remediation_key="", rationale=control.get("userImpact") or control.get("implementationCost") or "Microsoft Secure Score improvement action.", implementation=control.get("remediation") or "Review Microsoft's recommended action and validate against the client's environment.", license_note="Confirm tenant licensing before implementation.")
    if match: base.update(RULES[match])
    return base
