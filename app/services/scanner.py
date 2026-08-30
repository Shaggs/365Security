from sqlalchemy.orm import Session
import hashlib, json
from datetime import datetime, timezone

from app.core.models import Tenant, Scan, Finding
from app.graph.client import GraphClient
from app.services.recommendations import classify
from app.services.tenant_intelligence import collect_tenant_intelligence
from app.core.security_models import ScanMetadata


async def scan_tenant(
    db: Session,
    tenant: Tenant,
    token: str,
    scan_type: str = "MANUAL",
    initiated_by_user_id: int | None = None,
    operation_id: int | None = None,
) -> Scan:
    g = GraphClient(token)

    org = await g.get(
        "/organization?$select=id,displayName,verifiedDomains"
    )

    scores = await g.get(
        "/security/secureScores?$top=1"
    )

    controls = await g.get(
        "/security/secureScoreControlProfiles?$top=250"
    )

    score_obj = (scores.get("value") or [{}])[0]
    org_obj = (org.get("value") or [{}])[0]

    current = float(score_obj.get("currentScore") or 0)
    max_score = float(score_obj.get("maxScore") or 0)

    percent = (
        round((current / max_score) * 100, 1)
        if max_score
        else 0
    )

    remaining = round(
        max(0.0, max_score - current),
        2,
    )

    tenant.display_name = (
        org_obj.get("displayName")
        or tenant.display_name
    )

    domains = org_obj.get("verifiedDomains") or []

    default_domain = next(
        (
            d.get("name")
            for d in domains
            if d.get("isDefault")
        ),
        "",
    )

    tenant.primary_domain = (
        default_domain
        or tenant.primary_domain
    )

    scan = Scan(
        tenant_id_fk=tenant.id,
        secure_score=current,
        max_score=max_score,
        percent=percent,
        active_users=int(
            score_obj.get("activeUserCount") or 0
        ),
        payload={
            "secureScore": score_obj,
            "enabledServices":
                score_obj.get("enabledServices") or [],
            "licensedUserCount":
                score_obj.get("licensedUserCount") or 0,
        },
    )

    db.add(scan)
    db.flush()

    # Build Microsoft control-profile lookup
    profile_by_name = {}

    for profile in controls.get("value", []):
        if profile.get("deprecated"):
            continue

        key = (
            profile.get("controlName")
            or profile.get("id")
        )

        if key:
            profile_by_name[key] = profile

    tenant_control_scores = (
        score_obj.get("controlScores") or []
    )

    candidates = []

    for cs in tenant_control_scores:
        control_name = cs.get("controlName")

        if not control_name:
            continue

        profile = profile_by_name.get(control_name)

        if not profile:
            continue

        achieved = float(
            cs.get("score") or 0
        )

        control_max = float(
            profile.get("maxScore") or 0
        )

        if control_max <= 0:
            continue

        raw_gain = round(
            max(0.0, control_max - achieved),
            2,
        )

        if raw_gain <= 0:
            continue

        candidates.append(
            {
                "cs": cs,
                "profile": profile,
                "achieved": achieved,
                "control_max": control_max,
                "raw_gain": raw_gain,
            }
        )

    # Highest-value controls first.
    candidates.sort(
        key=lambda x: x["raw_gain"],
        reverse=True,
    )

    budget = remaining
    mapped_gain = 0.0
    findings_created = 0

    for item in candidates:
        if budget <= 0:
            break

        profile = item["profile"]
        cs = item["cs"]

        gain = round(
            min(item["raw_gain"], budget),
            2,
        )

        if gain <= 0:
            continue

        overlay = classify(profile)

        raw = dict(profile)
        raw["_tenantControlScore"] = cs
        raw["_rawCalculatedGain"] = item["raw_gain"]
        raw["_reconciledGain"] = gain

        db.add(
            Finding(
                scan_id=scan.id,
                control_id=(
                    profile.get("controlName")
                    or profile.get("id")
                    or "unknown"
                ),
                title=(
                    profile.get("title")
                    or cs.get("description")
                    or "Microsoft Secure Score improvement"
                ),
                category=(
                    profile.get("controlCategory")
                    or cs.get("controlCategory")
                    or "General"
                ),
                current_score=item["achieved"],
                max_score=item["control_max"],
                possible_gain=gain,
                raw=raw,
                **overlay,
            )
        )

        budget = round(
            max(0.0, budget - gain),
            2,
        )

        mapped_gain = round(
            mapped_gain + gain,
            2,
        )

        findings_created += 1

    # Microsoft can report remaining Secure Score that does not
    # cleanly reconcile to the returned control/profile pairs.
    #
    # Rather than inventing controls, preserve that remainder as
    # an explicit review-only finding.
    if budget > 0.01:
        db.add(
            Finding(
                scan_id=scan.id,
                control_id="microsoft-unmapped-remaining-score",
                title=(
                    "Additional Microsoft Secure Score "
                    "improvements require review"
                ),
                category="Microsoft Secure Score",
                current_score=0,
                max_score=budget,
                possible_gain=budget,
                priority="RECOMMENDED",
                cost_band="Review",
                effort="MEDIUM",
                user_impact="REVIEW",
                risk="MEDIUM",
                automatable=False,
                remediation_key="",
                rationale=(
                    "Microsoft reports additional remaining "
                    "Secure Score points that could not be "
                    "reconciled safely to an individual control "
                    "returned by the current Graph response."
                ),
                implementation=(
                    "Review Microsoft Secure Score directly and "
                    "validate the outstanding controls before "
                    "making changes."
                ),
                license_note=(
                    "Licence requirements must be confirmed "
                    "before implementation."
                ),
                raw={
                    "synthetic": True,
                    "reason": "unmapped_secure_score_remainder",
                    "remaining": budget,
                },
            )
        )

        findings_created += 1

    scan.payload = {
        **scan.payload,
        "diagnostics": {
            "tenantControlCount":
                len(tenant_control_scores),

            "controlProfileCount":
                len(controls.get("value", [])),

            "matchedCandidateCount":
                len(candidates),

            "findingsCreated":
                findings_created,

            "mappedGain":
                mapped_gain,

            "unmappedGain":
                budget,

            "microsoftRemaining":
                remaining,

            "reconciledTotal":
                round(mapped_gain + budget, 2),
        },
    }

    intelligence = await collect_tenant_intelligence(g)

    scan.payload = {
        **scan.payload,
        "tenantIntelligence": intelligence,
    }

    db.flush()
    canonical = json.dumps({"id": scan.id, "tenant_id": tenant.id, "score": current, "max": max_score, "percent": percent, "payload": scan.payload}, sort_keys=True, separators=(",", ":"), default=str)
    db.add(ScanMetadata(scan_id=scan.id, scan_type=scan_type, status="SUCCESS", initiated_by_user_id=initiated_by_user_id, operation_id=operation_id, schema_version=1, snapshot_hash=hashlib.sha256(canonical.encode()).hexdigest(), completed_at=datetime.now(timezone.utc)))
    db.commit()
    db.refresh(scan)

    return scan
