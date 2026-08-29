from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.core.models import Tenant, Finding, Change
from app.graph.client import GraphClient

BREAK_GLASS_NOTE = "IMPORTANT: exclude at least two tested emergency access accounts before enabling any tenant-wide CA policy."

async def apply(db: Session, tenant: Tenant, finding: Finding, token: str, requested_by: str = "technician") -> Change:
    g = GraphClient(token)
    change = Change(tenant_id_fk=tenant.id, finding_id=finding.id, action_key=finding.remediation_key, requested_by=requested_by)
    db.add(change); db.flush()
    try:
        if finding.remediation_key == "ca_block_legacy":
            policies = await g.get("/identity/conditionalAccess/policies")
            change.before_state = {"matchingPolicies": [p for p in policies.get("value", []) if "legacy" in (p.get("displayName") or "").lower()]}
            body = {
                "displayName": "MSP - Block legacy authentication",
                "state": "enabledForReportingButNotEnforced",
                "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]}, "clientAppTypes": ["exchangeActiveSync", "other"]},
                "grantControls": {"operator": "OR", "builtInControls": ["block"]}
            }
            created = await g.post("/identity/conditionalAccess/policies", body)
            change.after_state = created; change.rollback_state = {"method":"DELETE", "path": f"/identity/conditionalAccess/policies/{created.get('id')}"}
            change.result_message = "Created in report-only mode. " + BREAK_GLASS_NOTE
        elif finding.remediation_key == "ca_require_mfa":
            policies = await g.get("/identity/conditionalAccess/policies")
            change.before_state = {"matchingPolicies": [p for p in policies.get("value", []) if "mfa" in (p.get("displayName") or "").lower()]}
            body = {
                "displayName": "MSP - Require MFA for all users",
                "state": "enabledForReportingButNotEnforced",
                "conditions": {"users": {"includeUsers": ["All"]}, "applications": {"includeApplications": ["All"]}, "clientAppTypes": ["all"]},
                "grantControls": {"operator":"OR", "builtInControls":["mfa"]}
            }
            created = await g.post("/identity/conditionalAccess/policies", body)
            change.after_state = created; change.rollback_state = {"method":"DELETE", "path": f"/identity/conditionalAccess/policies/{created.get('id')}"}
            change.result_message = "Created in report-only mode. " + BREAK_GLASS_NOTE
        else:
            raise ValueError("This finding is recommendation-only and does not have an automatic remediation handler.")
        change.status = "APPLIED"
    except Exception as e:
        change.status = "FAILED"; change.result_message = str(e)
    change.completed_at = datetime.now(timezone.utc)
    db.commit(); db.refresh(change)
    return change

async def rollback(db: Session, change: Change, token: str) -> Change:
    g = GraphClient(token)
    rb = change.rollback_state or {}
    if rb.get("method") == "DELETE":
        await g.delete(rb["path"])
        change.status = "ROLLED_BACK"
        change.result_message += " Rollback completed."
        db.commit()
    return change
