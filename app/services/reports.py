from io import BytesIO
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
from app.core.models import Tenant, Scan, Finding, Change
from app.core.timezone import local_datetime, local_date

PAGE_W, PAGE_H = A4

def _build(title, tenant, scan, findings, changes=None, after_scan=None):
    out = BytesIO()
    doc = SimpleDocTemplate(out, pagesize=A4, rightMargin=34, leftMargin=34, topMargin=34, bottomMargin=34)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Hero", parent=styles["Title"], alignment=TA_CENTER, fontSize=22, leading=26, spaceAfter=16))
    styles.add(ParagraphStyle(name="Small", parent=styles["BodyText"], fontSize=8, leading=10, textColor=colors.HexColor("#555555")))
    story = [Paragraph(title, styles["Hero"]), Paragraph(f"<b>Client:</b> {tenant.display_name}<br/><b>Tenant:</b> {tenant.primary_domain or tenant.tenant_id}<br/><b>Assessment date:</b> {local_date(scan.created_at)}", styles["BodyText"]), Spacer(1,14)]
    score_data = [["Current Secure Score", "Maximum", "Percentage", "Potential identified"], [f"{scan.secure_score:.1f}", f"{scan.max_score:.1f}", f"{scan.percent:.1f}%", f"+{sum(f.possible_gain for f in findings):.1f}"]]
    t = Table(score_data, colWidths=[120]*4); t.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#14213d")),("TEXTCOLOR",(0,0),(-1,0),colors.white),("ALIGN",(0,0),(-1,-1),"CENTER"),("GRID",(0,0),(-1,-1),0.5,colors.HexColor("#cccccc")),("BOTTOMPADDING",(0,0),(-1,-1),8),("TOPPADDING",(0,0),(-1,-1),8)])); story += [t, Spacer(1,16)]
    if after_scan:
        delta = after_scan.percent - scan.percent
        story += [Paragraph("Outcome", styles["Heading2"]), Paragraph(f"Secure Score moved from <b>{scan.percent:.1f}%</b> to <b>{after_scan.percent:.1f}%</b> ({delta:+.1f} percentage points). Microsoft Secure Score can take time to reflect some control changes, so this report records both applied configuration and the latest score observed.", styles["BodyText"]), Spacer(1,12)]
    if changes is None:
        story += [Paragraph("Recommended security improvements", styles["Heading2"]), Paragraph("Recommendations are prioritised for security benefit, cost, effort and likely user impact. A higher Secure Score is a useful indicator, but changes should be implemented because they reduce real risk - not solely to increase the score.", styles["BodyText"]), Spacer(1,8)]
    else:
        story += [Paragraph("Changes completed", styles["Heading2"])]
    rows = [["Priority", "Recommendation", "Gain", "Cost", "Effort", "Automation"]]
    for f in findings[:30]: rows.append([Paragraph(f.priority, styles["Small"]), Paragraph(f.title, styles["Small"]), Paragraph(f"+{f.possible_gain:.1f}", styles["Small"]), Paragraph(f.cost_band, styles["Small"]), Paragraph(f.effort, styles["Small"]), Paragraph("Available" if f.automatable else "Review", styles["Small"])])
    tbl = Table(rows, colWidths=[62,190,42,82,48,62], repeatRows=1)
    tbl.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#e9ecef")),("GRID",(0,0),(-1,-1),0.3,colors.HexColor("#c7c7c7")),("VALIGN",(0,0),(-1,-1),"TOP"),("FONTSIZE",(0,0),(-1,-1),8),("TOPPADDING",(0,0),(-1,-1),5),("BOTTOMPADDING",(0,0),(-1,-1),5)])); story += [tbl]
    if changes is not None:
        story += [Spacer(1,16), Paragraph("Remediation audit", styles["Heading2"])]
        cr = [["Action", "Status", "Requested by", "Result"]]
        for c in changes: cr.append([c.action_key, c.status, c.requested_by, Paragraph(c.result_message or "", styles["Small"])])
        ct = Table(cr, colWidths=[120,60,90,205], repeatRows=1); ct.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#e9ecef")),("GRID",(0,0),(-1,-1),0.3,colors.HexColor("#c7c7c7")),("VALIGN",(0,0),(-1,-1),"TOP"),("FONTSIZE",(0,0),(-1,-1),8)])); story += [ct]
    story += [Spacer(1,18), Paragraph("Important notes", styles["Heading2"]), Paragraph("Automated changes are intentionally conservative. Conditional Access changes are created in report-only mode first. Emergency access accounts, service accounts, legacy applications and client licensing must be validated before enforcement. This report is an advisory security assessment, not a guarantee against compromise.", styles["Small"])]
    doc.build(story)
    out.seek(0); return out.getvalue()

def assessment_pdf(tenant, scan, findings): return _build("Microsoft 365 Security Assessment Report", tenant, scan, findings)
def proposal_pdf(tenant, scan, findings): return _build("Microsoft 365 Security Improvement Proposal", tenant, scan, findings)
def completion_pdf(tenant, before_scan, after_scan, findings, changes): return _build("Microsoft 365 Security Remediation Report", tenant, before_scan, findings, changes=changes, after_scan=after_scan)
