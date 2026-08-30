import hashlib
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from app.audit.service import record
from app.core.db import get_db
from app.core.models import Change, Finding, Scan, Tenant
from app.core.security_models import Operation, ReportArtifact
from app.services.reports import assessment_pdf, completion_pdf, proposal_pdf

router = APIRouter()
REPORT_DIR = Path("reports")
RENDERER_VERSION = "3.0"


def _findings(db, scan):
    return (
        db.query(Finding)
        .filter(Finding.scan_id == scan.id)
        .order_by(Finding.possible_gain.desc())
        .all()
    )


def _snapshot(tenant, scan, findings, *, operation=None, after=None, changes=None):
    return {
        "tenant": {
            "id": tenant.id,
            "tenant_id": tenant.tenant_id,
            "display_name": tenant.display_name,
            "primary_domain": tenant.primary_domain,
        },
        "scan": {
            "id": scan.id,
            "secure_score": scan.secure_score,
            "max_score": scan.max_score,
            "percent": scan.percent,
            "active_users": scan.active_users,
            "payload": scan.payload,
            "created_at": scan.created_at.isoformat(),
        },
        "after_scan": (
            {
                "id": after.id,
                "secure_score": after.secure_score,
                "max_score": after.max_score,
                "percent": after.percent,
                "payload": after.payload,
                "created_at": after.created_at.isoformat(),
            }
            if after
            else None
        ),
        "findings": [
            {
                "id": f.id,
                "control_id": f.control_id,
                "title": f.title,
                "category": f.category,
                "possible_gain": f.possible_gain,
                "priority": f.priority,
                "cost_band": f.cost_band,
                "effort": f.effort,
                "risk": f.risk,
                "automatable": f.automatable,
                "rationale": f.rationale,
                "implementation": f.implementation,
            }
            for f in findings
        ],
        "operation": (
            {
                "id": operation.id,
                "type": operation.operation_type,
                "status": operation.status,
                "requested_state": operation.requested_state,
                "started_at": operation.started_at.isoformat(),
                "completed_at": operation.completed_at.isoformat() if operation.completed_at else None,
            }
            if operation
            else None
        ),
        "changes": [
            {
                "id": c.id,
                "action_key": c.action_key,
                "status": c.status,
                "requested_by": c.requested_by,
                "before_state": c.before_state,
                "after_state": c.after_state,
                "result_message": c.result_message,
            }
            for c in (changes or [])
        ],
    }


def _persist(db, request, tenant, report_type, source, pdf, snapshot, *, before=None, after=None, operation=None):
    REPORT_DIR.mkdir(exist_ok=True)
    name = f"{uuid.uuid4()}.pdf"
    path = REPORT_DIR / name
    path.write_bytes(pdf)
    digest = hashlib.sha256(pdf).hexdigest()

    artifact = ReportArtifact(
        tenant_id_fk=tenant.id,
        report_type=report_type,
        source_scan_id=source.id,
        before_scan_id=before.id if before else None,
        after_scan_id=after.id if after else None,
        operation_id=operation.id if operation else None,
        generated_by_user_id=request.state.user.id,
        renderer_version=RENDERER_VERSION,
        source_snapshot=snapshot,
        storage_path=name,
        content_sha256=digest,
    )
    db.add(artifact)
    db.flush()

    record(
        db,
        action="REPORT_GENERATE",
        status="SUCCESS",
        actor_user_id=request.state.user.id,
        tenant_id=tenant.id,
        operation_id=operation.id if operation else None,
        target_type="REPORT",
        target_id=artifact.id,
        requested={"report_type": report_type, "source_scan_id": source.id},
        resulting={"sha256": digest, "renderer_version": RENDERER_VERSION},
        ip_address=request.state.client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()
    return artifact


def _response(pdf, artifact, tenant):
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in tenant.display_name).strip("-") or "tenant"
    return Response(
        pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'inline; filename="{safe}-{artifact.report_type.lower()}.pdf"',
            "X-Report-Artifact": str(artifact.id),
            "X-Report-SHA256": artifact.content_sha256,
        },
    )


@router.post("/tenant/{tenant_id}/reports/assessment")
def assessment(tenant_id: int, request: Request, db: Session = Depends(get_db)):
    tenant = db.get(Tenant, tenant_id)
    scan = (
        db.query(Scan)
        .filter(Scan.tenant_id_fk == tenant_id)
        .order_by(Scan.created_at.desc())
        .first()
        if tenant
        else None
    )
    if not scan:
        raise HTTPException(404, "Run a scan first")

    findings = _findings(db, scan)
    pdf = assessment_pdf(tenant, scan, findings)
    snap = _snapshot(tenant, scan, findings)
    artifact = _persist(db, request, tenant, "ASSESSMENT", scan, pdf, snap)
    return _response(pdf, artifact, tenant)


@router.post("/tenant/{tenant_id}/reports/proposal")
def proposal(tenant_id: int, request: Request, db: Session = Depends(get_db)):
    tenant = db.get(Tenant, tenant_id)
    scan = (
        db.query(Scan)
        .filter(Scan.tenant_id_fk == tenant_id)
        .order_by(Scan.created_at.desc())
        .first()
        if tenant
        else None
    )
    if not scan:
        raise HTTPException(404, "Run a scan first")

    findings = _findings(db, scan)
    pdf = proposal_pdf(tenant, scan, findings)
    snap = _snapshot(tenant, scan, findings)
    artifact = _persist(db, request, tenant, "PROPOSAL", scan, pdf, snap)
    return _response(pdf, artifact, tenant)


@router.post("/tenant/{tenant_id}/reports/completion")
def completion(tenant_id: int, request: Request, db: Session = Depends(get_db)):
    tenant = db.get(Tenant, tenant_id)
    op = (
        db.query(Operation)
        .filter(
            Operation.tenant_id_fk == tenant_id,
            Operation.operation_type.in_(["HARDENING", "REMEDIATION"]),
            Operation.status.in_(["SUCCESS", "PARTIAL"]),
            Operation.before_scan_id.isnot(None),
            Operation.after_scan_id.isnot(None),
        )
        .order_by(Operation.completed_at.desc())
        .first()
        if tenant
        else None
    )
    if not op:
        raise HTTPException(
            409,
            "A completion report requires a genuine hardening/remediation run with an explicit before/after scan pair",
        )

    before = db.get(Scan, op.before_scan_id)
    after = db.get(Scan, op.after_scan_id)
    if not before or not after or before.tenant_id_fk != tenant_id or after.tenant_id_fk != tenant_id:
        raise HTTPException(409, "The hardening scan pair is invalid")

    findings = _findings(db, before)
    changes = (
        db.query(Change)
        .filter(Change.tenant_id_fk == tenant_id, Change.operation_id == op.id)
        .order_by(Change.created_at)
        .all()
    )
    pdf = completion_pdf(tenant, before, after, findings, changes)
    snap = _snapshot(
        tenant,
        before,
        findings,
        operation=op,
        after=after,
        changes=changes,
    )
    artifact = _persist(
        db,
        request,
        tenant,
        "COMPLETION",
        before,
        pdf,
        snap,
        before=before,
        after=after,
        operation=op,
    )
    return _response(pdf, artifact, tenant)


@router.get("/tenant/{tenant_id}/reports")
def history(tenant_id: int, request: Request, db: Session = Depends(get_db)):
    tenant = db.get(Tenant, tenant_id)
    if not tenant:
        raise HTTPException(404)

    artifacts = (
        db.query(ReportArtifact)
        .filter(ReportArtifact.tenant_id_fk == tenant_id)
        .order_by(ReportArtifact.created_at.desc())
        .all()
    )
    latest = (
        db.query(Scan)
        .filter(Scan.tenant_id_fk == tenant_id)
        .order_by(Scan.created_at.desc())
        .first()
    )
    completion_operation = (
        db.query(Operation)
        .filter(
            Operation.tenant_id_fk == tenant_id,
            Operation.operation_type.in_(["HARDENING", "REMEDIATION"]),
            Operation.status.in_(["SUCCESS", "PARTIAL"]),
            Operation.before_scan_id.isnot(None),
            Operation.after_scan_id.isnot(None),
        )
        .order_by(Operation.completed_at.desc())
        .first()
    )

    return request.app.state.templates.TemplateResponse(
        "report_history.html",
        {
            "request": request,
            "tenant": tenant,
            "artifacts": artifacts,
            "latest": latest,
            "can_completion": completion_operation is not None,
        },
    )


@router.get("/report/artifact/{artifact_id}/download")
def download(artifact_id: int, request: Request, db: Session = Depends(get_db)):
    artifact = db.get(ReportArtifact, artifact_id)
    if not artifact:
        raise HTTPException(404)

    path = REPORT_DIR / artifact.storage_path
    if not path.is_file():
        raise HTTPException(410, "Historical report file is unavailable")

    pdf = path.read_bytes()
    if hashlib.sha256(pdf).hexdigest() != artifact.content_sha256:
        raise HTTPException(409, "Historical report integrity check failed")

    record(
        db,
        action="REPORT_DOWNLOAD",
        status="SUCCESS",
        actor_user_id=request.state.user.id,
        tenant_id=artifact.tenant_id_fk,
        target_type="REPORT",
        target_id=artifact.id,
        resulting={"sha256_verified": True},
        ip_address=request.state.client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    db.commit()

    return Response(
        pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="report-{artifact.id}.pdf"'},
    )
