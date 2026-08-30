from sqlalchemy.orm import Session
import hashlib, json
from datetime import datetime, timezone
from app.core.models import Tenant, Scan, Finding
from app.graph.client import GraphClient
from app.services.recommendations import classify
from app.services.tenant_intelligence import collect_tenant_intelligence
from app.core.security_models import ScanMetadata

async def _all_values(g, path, max_pages=20):
    values=[]; next_url=path; pages=0
    while next_url and pages < max_pages:
        payload=await g.get(next_url)
        values.extend(payload.get("value") or [])
        next_url=payload.get("@odata.nextLink")
        pages += 1
    return values, pages

def _profile_key(p): return p.get("controlName") or p.get("id") or ""
def _score_key(s): return s.get("controlName") or s.get("controlId") or ""

async def scan_tenant(db: Session, tenant: Tenant, token: str, scan_type="MANUAL",
                      initiated_by_user_id=None, operation_id=None) -> Scan:
    g=GraphClient(token)
    org=await g.get("/organization?$select=id,displayName,verifiedDomains")
    scores=await g.get("/security/secureScores?$top=1")
    profiles, profile_pages=await _all_values(g, "/security/secureScoreControlProfiles?$top=250")

    score_obj=(scores.get("value") or [{}])[0]
    org_obj=(org.get("value") or [{}])[0]
    current=float(score_obj.get("currentScore") or 0)
    max_score=float(score_obj.get("maxScore") or 0)
    percent=round((current/max_score)*100,1) if max_score else 0
    remaining=round(max(0.0,max_score-current),2)

    tenant.display_name=org_obj.get("displayName") or tenant.display_name
    domains=org_obj.get("verifiedDomains") or []
    default_domain=next((d.get("name") for d in domains if d.get("isDefault")),"")
    tenant.primary_domain=default_domain or tenant.primary_domain

    scan=Scan(tenant_id_fk=tenant.id,secure_score=current,max_score=max_score,percent=percent,
              active_users=int(score_obj.get("activeUserCount") or 0),
              payload={"secureScore":score_obj,
                       "enabledServices":score_obj.get("enabledServices") or [],
                       "licensedUserCount":score_obj.get("licensedUserCount") or 0})
    db.add(scan); db.flush()

    tenant_scores=score_obj.get("controlScores") or []
    score_map={_score_key(x):x for x in tenant_scores if _score_key(x)}
    catalog=[]; scored=complete=partial=outstanding=auto_count=0; auto_gain=0.0

    for profile in profiles:
        if profile.get("deprecated"): continue
        key=_profile_key(profile)
        if not key: continue
        score=score_map.get(key); matched=score is not None
        achieved=float((score or {}).get("score") or 0)
        ctl_max=float(profile.get("maxScore") or 0)

        if matched:
            scored += 1
            gain=round(max(0.0,ctl_max-achieved),2)
            if ctl_max>0 and achieved>=ctl_max:
                status="COMPLETE"; complete += 1
            elif achieved>0:
                status="PARTIAL"; partial += 1
            else:
                status="OUTSTANDING"; outstanding += 1
        else:
            # Full catalogue item, but Microsoft is not currently scoring it for this tenant.
            status="NOT_SCORED"; gain=0.0

        overlay=classify(profile)
        raw=dict(profile)
        raw["_tenantControlScore"]=score
        raw["_catalogStatus"]=status
        raw["_scoreMatched"]=matched
        raw["_catalogMaxScore"]=ctl_max

        if overlay.get("automatable") and status in {"OUTSTANDING","PARTIAL"}:
            auto_count += 1; auto_gain=round(auto_gain+gain,2)

        db.add(Finding(
            scan_id=scan.id, control_id=key,
            title=profile.get("title") or (score or {}).get("description") or key,
            category=profile.get("controlCategory") or (score or {}).get("controlCategory") or "General",
            current_score=achieved,max_score=ctl_max,possible_gain=gain,raw=raw,**overlay))

        catalog.append({"control_id":key,"title":profile.get("title") or key,
                        "category":profile.get("controlCategory") or "General",
                        "service":profile.get("service") or "","status":status,
                        "score_matched":matched,"current_score":achieved,"max_score":ctl_max,
                        "possible_gain":gain,"automatable":bool(overlay.get("automatable")),
                        "remediation_key":overlay.get("remediation_key") or "",
                        "license_requirement":overlay.get("license_note") or ""})

    scan.payload={**scan.payload,"improvementCatalogue":catalog,
        "diagnostics":{"controlProfileCount":len(profiles),"profilePages":profile_pages,
                       "catalogueCount":len(catalog),"tenantControlCount":len(tenant_scores),
                       "scoredControlCount":scored,"completedControlCount":complete,
                       "partialControlCount":partial,"outstandingControlCount":outstanding,
                       "automatableControlCount":auto_count,"automatableGain":auto_gain,
                       "microsoftRemaining":remaining}}
    scan.payload={**scan.payload,"tenantIntelligence":await collect_tenant_intelligence(g)}

    db.flush()
    canonical=json.dumps({"id":scan.id,"tenant_id":tenant.id,"score":current,"max":max_score,
                          "percent":percent,"payload":scan.payload},
                         sort_keys=True,separators=(",",":"),default=str)
    db.add(ScanMetadata(scan_id=scan.id,scan_type=scan_type,status="SUCCESS",
                        initiated_by_user_id=initiated_by_user_id,operation_id=operation_id,
                        schema_version=2,snapshot_hash=hashlib.sha256(canonical.encode()).hexdigest(),
                        completed_at=datetime.now(timezone.utc)))
    db.commit(); db.refresh(scan); return scan
