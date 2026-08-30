
from app.services.remediation_registry import route_control

def _text(control):
    return " ".join(str(control.get(k) or "") for k in ("title","controlName","remediation","description")).lower()

def classify(control: dict) -> dict:
    text=_text(control)
    route=route_control(control)
    risk="HIGH" if any(x in text for x in (
        "mfa","multi-factor","legacy authentication","clear text credential","clear-text credential",
        "privileged","administrator","local admin","laps","phish","impersonat","forward",
        "krbtgt","certificate","risky app","service account")) else "MEDIUM"
    priority="QUICK WIN" if route.mode=="AUTO" and route.safe_for_fix_all else "RECOMMENDED"
    rationale=control.get("threats") or control.get("userImpact") or route.reason or "Microsoft security improvement action."
    if not isinstance(rationale,str):
        rationale=route.reason or "Microsoft security improvement action."
    return dict(
        priority=priority,cost_band="",
        effort=str(control.get("implementationCost") or "MEDIUM").upper(),
        user_impact=str(control.get("userImpact") or "REVIEW").upper(),
        risk=risk,automatable=bool(route.handler and route.mode in {"AUTO","CONFIRM","CONFIGURE"}),
        remediation_key=route.handler,rationale=rationale,
        implementation=control.get("remediation") or route.reason or "Review Microsoft's recommended action and affected assets.",
        license_note="Confirm tenant workload licensing and feature availability.")
