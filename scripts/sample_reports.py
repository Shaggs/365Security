import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from datetime import datetime, timezone, timedelta
from app.core.models import Tenant, Scan, Finding, Change
from app.services.reports import proposal_pdf, completion_pdf

t=Tenant(tenant_id="00000000-0000-0000-0000-000000000000",display_name="Example Client Pty Ltd",primary_domain="exampleclient.com.au")
b=Scan(secure_score=42,max_score=100,percent=42,created_at=datetime.now(timezone.utc)-timedelta(days=7))
a=Scan(secure_score=71,max_score=100,percent=71,created_at=datetime.now(timezone.utc))
fs=[
Finding(title="Require multifactor authentication for administrative roles",priority="QUICK WIN",possible_gain=10,cost_band="$0 / existing licence",effort="LOW",automatable=True,rationale="Reduces account takeover risk."),
Finding(title="Block legacy authentication",priority="QUICK WIN",possible_gain=8,cost_band="$0 / existing licence",effort="LOW",automatable=True,rationale="Prevents bypass of modern authentication protections."),
Finding(title="Review privileged role assignments",priority="RECOMMENDED",possible_gain=6,cost_band="$0",effort="LOW",automatable=False,rationale="Reduces privileged attack surface."),
]
cs=[Change(action_key="ca_block_legacy",status="APPLIED",requested_by="Consultant",result_message="Created Conditional Access policy in report-only mode.")]
open("reports/sample-security-proposal.pdf","wb").write(proposal_pdf(t,b,fs))
open("reports/sample-security-remediation.pdf","wb").write(completion_pdf(t,b,a,fs,cs))
print("sample reports written")
