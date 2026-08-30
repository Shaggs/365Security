from io import BytesIO
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak

from app.core.timezone import local_datetime

PAGE_W, PAGE_H = A4
NAVY = colors.HexColor("#14213D")
BLUE = colors.HexColor("#2D6CDF")
LIGHT = colors.HexColor("#F4F6F9")
MID = colors.HexColor("#D7DDE5")
TEXT = colors.HexColor("#263238")
MUTED = colors.HexColor("#667085")


def _styles():
    s = getSampleStyleSheet()
    s.add(ParagraphStyle(name="Hero", parent=s["Title"], alignment=TA_CENTER, fontSize=22, leading=26, textColor=NAVY, spaceAfter=8))
    s.add(ParagraphStyle(name="Subtitle", parent=s["BodyText"], alignment=TA_CENTER, fontSize=9, leading=12, textColor=MUTED, spaceAfter=14))
    s.add(ParagraphStyle(name="Section", parent=s["Heading2"], fontSize=14, leading=18, textColor=NAVY, spaceBefore=10, spaceAfter=7))
    s.add(ParagraphStyle(name="Small", parent=s["BodyText"], fontSize=8, leading=10, textColor=TEXT))
    s.add(ParagraphStyle(name="Note", parent=s["BodyText"], fontSize=8, leading=10, textColor=MUTED))
    return s


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(MUTED)
    canvas.drawString(16 * mm, 10 * mm, "M365 Security Advisor")
    canvas.drawRightString(PAGE_W - 16 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _table(rows, widths, header=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("GRID", (0, 0), (-1, -1), 0.3, MID),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]
    if header:
        style += [
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT]),
        ]
    t.setStyle(TableStyle(style))
    return t


def _meta(tenant, scan, styles, label):
    return [
        Paragraph(label, styles["Hero"]),
        Paragraph(
            f"{tenant.display_name}<br/>{tenant.primary_domain or tenant.tenant_id}<br/>"
            f"Snapshot: {local_datetime(scan.created_at)}",
            styles["Subtitle"],
        ),
    ]


def _tenant_intelligence(scan):
    return (scan.payload or {}).get("tenantIntelligence", {}) or {}


def _readiness(scan):
    return _tenant_intelligence(scan).get("readiness", {}) or {}


def _score_summary(scan, styles):
    readiness = _readiness(scan)
    rows = [
        ["Microsoft Secure Score", "Security Readiness", "Maturity", "Active Users"],
        [
            f"{scan.percent:.1f}%",
            f"{float(readiness.get('score') or 0):.1f}%" if readiness.get("score") is not None else "Unknown",
            str(readiness.get("maturity") or "UNKNOWN"),
            str(scan.active_users or 0),
        ],
    ]
    return _table(rows, [43 * mm] * 4)


def _risk_findings(findings, styles, limit=25):
    rows = [["Priority", "Recommendation", "Potential", "Cost", "Effort"]]
    for f in findings[:limit]:
        rows.append([
            Paragraph(str(f.priority or ""), styles["Small"]),
            Paragraph(str(f.title or ""), styles["Small"]),
            f"+{float(f.possible_gain or 0):.1f}",
            str(f.cost_band or "Review"),
            str(f.effort or "Review"),
        ])
    if len(rows) == 1:
        rows.append(["-", "No outstanding Secure Score findings in this snapshot.", "-", "-", "-"])
    return _table(rows, [25 * mm, 84 * mm, 20 * mm, 24 * mm, 22 * mm])


def assessment_pdf(tenant, scan, findings):
    out = BytesIO()
    styles = _styles()
    doc = SimpleDocTemplate(out, pagesize=A4, rightMargin=16*mm, leftMargin=16*mm, topMargin=16*mm, bottomMargin=18*mm)

    ti = _tenant_intelligence(scan)
    users = ti.get("users", {}) or {}
    auth = ti.get("authentication", {}) or {}
    ca = ti.get("conditionalAccess", {}) or {}
    devices = ti.get("devices", {}) or {}

    story = _meta(tenant, scan, styles, "Microsoft 365 Security Assessment")
    story += [
        _score_summary(scan, styles),
        Spacer(1, 10),
        Paragraph("Executive assessment", styles["Section"]),
        Paragraph(
            "This report records the tenant's observed Microsoft 365 security posture at a single point in time. "
            "It combines Microsoft Secure Score with tenant configuration evidence so remediation can be prioritised by real risk, not score alone.",
            styles["BodyText"],
        ),
        Spacer(1, 8),
        Paragraph("Tenant posture", styles["Section"]),
        _table(
            [
                ["Area", "Observed state"],
                ["Active licensed users", str(users.get("licensedMembers", "Unknown"))],
                ["Blocked / retained accounts", str(users.get("blockedMembers", "Unknown"))],
                ["MFA registration", f"{auth.get('mfaPercent', 'Unknown')}%"],
                ["Conditional Access", f"{ca.get('enabled', 'Unknown')} enabled / {ca.get('reportOnly', 'Unknown')} report-only"],
                ["Managed devices", f"{devices.get('managed', 'Unknown')} / {devices.get('total', 'Unknown')}"],
            ],
            [62 * mm, 110 * mm],
        ),
        Spacer(1, 10),
        Paragraph("Prioritised security improvements", styles["Section"]),
        _risk_findings(findings, styles),
        Spacer(1, 12),
        Paragraph("Assessment notes", styles["Section"]),
        Paragraph(
            "Secure Score can lag behind configuration changes. Unknown or unavailable data is shown as such rather than being treated as a pass. "
            "Licensing, emergency access accounts, service accounts and business requirements should be validated before remediation.",
            styles["Note"],
        ),
    ]

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return out.getvalue()


def proposal_pdf(tenant, scan, findings):
    out = BytesIO()
    styles = _styles()
    doc = SimpleDocTemplate(out, pagesize=A4, rightMargin=16*mm, leftMargin=16*mm, topMargin=16*mm, bottomMargin=18*mm)

    story = _meta(tenant, scan, styles, "Microsoft 365 Security Hardening Proposal")
    story += [
        _score_summary(scan, styles),
        Spacer(1, 10),
        Paragraph("Purpose", styles["Section"]),
        Paragraph(
            "This proposal describes recommended security improvements identified from the assessment snapshot above. "
            "No change is represented as completed by this document.",
            styles["BodyText"],
        ),
        Spacer(1, 8),
        Paragraph("Recommended work", styles["Section"]),
    ]

    rows = [["Priority", "Proposed change", "Why", "Cost", "Effort"]]
    for f in findings[:25]:
        rows.append([
            str(f.priority or ""),
            Paragraph(str(f.title or ""), styles["Small"]),
            Paragraph(str(f.rationale or "Reduce identified Microsoft 365 security risk."), styles["Small"]),
            str(f.cost_band or "Review"),
            str(f.effort or "Review"),
        ])
    if len(rows) == 1:
        rows.append(["-", "No outstanding recommendations.", "-", "-", "-"])

    story += [
        _table(rows, [22*mm, 60*mm, 55*mm, 20*mm, 20*mm]),
        Spacer(1, 12),
        Paragraph("Implementation controls", styles["Section"]),
        Paragraph(
            "Implementation should use the authenticated remediation workflow. Each applied change should record the technician, before state, requested state, resulting state, Microsoft Graph result and verification outcome. "
            "A fresh post-change scan should then be captured before a completion report is issued.",
            styles["BodyText"],
        ),
        Spacer(1, 8),
        Paragraph("Commercial / licensing note", styles["Section"]),
        Paragraph(
            "Some controls depend on Microsoft 365 or Entra licensing. Licensing requirements and user impact must be validated before implementation.",
            styles["Note"],
        ),
    ]

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return out.getvalue()


def completion_pdf(tenant, before_scan, after_scan, findings, changes):
    out = BytesIO()
    styles = _styles()
    doc = SimpleDocTemplate(out, pagesize=A4, rightMargin=16*mm, leftMargin=16*mm, topMargin=16*mm, bottomMargin=18*mm)

    before_ready = _readiness(before_scan)
    after_ready = _readiness(after_scan)
    score_delta = after_scan.percent - before_scan.percent

    story = _meta(tenant, after_scan, styles, "Microsoft 365 Security Hardening Completion Report")
    story += [
        Paragraph("Verified before / after", styles["Section"]),
        _table(
            [
                ["Metric", "Before", "After", "Change"],
                ["Microsoft Secure Score", f"{before_scan.percent:.1f}%", f"{after_scan.percent:.1f}%", f"{score_delta:+.1f} pp"],
                [
                    "Security Readiness",
                    f"{float(before_ready.get('score') or 0):.1f}%" if before_ready.get("score") is not None else "Unknown",
                    f"{float(after_ready.get('score') or 0):.1f}%" if after_ready.get("score") is not None else "Unknown",
                    f"{(float(after_ready.get('score') or 0)-float(before_ready.get('score') or 0)):+.1f} pp"
                    if before_ready.get("score") is not None and after_ready.get("score") is not None else "Unknown",
                ],
                ["Maturity", str(before_ready.get("maturity") or "UNKNOWN"), str(after_ready.get("maturity") or "UNKNOWN"), ""],
            ],
            [54*mm, 38*mm, 38*mm, 34*mm],
        ),
        Spacer(1, 10),
        Paragraph("Changes recorded", styles["Section"]),
    ]

    rows = [["Action", "Status", "Requested by", "Verification / result"]]
    for c in changes:
        rows.append([
            Paragraph(str(c.action_key or ""), styles["Small"]),
            str(c.status or ""),
            str(c.requested_by or ""),
            Paragraph(str(c.result_message or c.after_state or ""), styles["Small"]),
        ])
    if len(rows) == 1:
        rows.append(["No individual Change rows were attached to this operation.", "-", "-", "-"])

    story += [
        _table(rows, [50*mm, 28*mm, 40*mm, 58*mm]),
        Spacer(1, 12),
        Paragraph("Outstanding recommendations", styles["Section"]),
        _risk_findings(findings, styles, limit=15),
        Spacer(1, 12),
        Paragraph("Completion statement", styles["Section"]),
        Paragraph(
            "This document is generated only from a recorded successful/partial hardening or remediation operation with explicit before and after scan snapshots. "
            "Microsoft Secure Score may continue to recalculate after configuration changes; the immutable snapshots and audit trail remain the evidence of what was observed and changed.",
            styles["Note"],
        ),
    ]

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return out.getvalue()
