# M365 Security Advisor V5

Docker-first multi-tenant Microsoft 365 security assessment and remediation portal.

## What it does

- Microsoft Entra multi-tenant sign-in.
- Pulls the live Microsoft Secure Score and Secure Score control profiles through Microsoft Graph.
- Adds an MSP-focused priority overlay: Quick Win / Recommended, cost, effort, user impact, risk and automation availability.
- Maintains per-customer scan history.
- Generates a customer-facing **Security Improvement Proposal PDF** before work begins.
- Supports conservative approval-driven remediations. The included Conditional Access handlers create policies in **report-only** mode rather than enforcing them immediately.
- Records before/after/rollback state and an audit trail.
- Generates a **Security Remediation Report PDF** after a new scan, showing the before/after score and work completed.
- Can email either PDF through SMTP.
- Provides an MSP-wide customer dashboard.

## Important design choice

Secure Score is the source metric, not the product goal. A recommendation should be implemented only when it lowers real risk and is appropriate for the client's licensing and business requirements. Never blindly enable a Conditional Access policy tenant-wide. Validate emergency access accounts, service accounts, legacy clients and exclusions first.

## Microsoft Graph permissions

### Read-only assessment

- `SecurityEvents.Read.All` - Secure Score and control profiles.
- `Policy.Read.All` - Conditional Access policy inventory.
- `Directory.Read.All` - directory posture checks as the scanner grows.
- `Reports.Read.All` - reporting/sign-in posture checks.
- `Organization.Read.All` - tenant metadata.

### Elevated remediation (requested only for approved changes)

- `Policy.ReadWrite.ConditionalAccess`
- `Policy.ReadWrite.AuthenticationMethod`
- `Directory.ReadWrite.All` only where a future remediation genuinely needs it; remove it if unused in your deployment.

Keep the app registration permission set least-privileged. Microsoft permissions and role requirements change over time, so review Microsoft Learn before production deployment.

## Entra app registration

1. Create an app registration set to **Accounts in any organizational directory**.
2. Add the Web redirect URI from `MS_REDIRECT_URI`.
3. Create a client secret or, preferably for production, move to certificate credentials.
4. Add the read-only delegated Graph permissions above and grant consent as appropriate.
5. Add elevated permissions only if you want one-click remediation. The user must also hold an Entra role allowed to perform the underlying operation.

## Start

```bash
cp .env.example .env
python scripts/generate_key.py
# put the output into TOKEN_ENCRYPTION_KEY in .env
# set POSTGRES_PASSWORD and make DATABASE_URL use the same password
docker compose up -d --build
```

Open `http://server:8088` (or publish it behind your HTTPS reverse proxy).

## Recommended production hardening

- HTTPS only; put the app behind a trusted reverse proxy.
- Use certificate-based Microsoft app credentials instead of a long-lived client secret.
- Put secrets in Docker secrets / a secret manager rather than committing `.env`.
- Back up PostgreSQL and the PDF/audit data.
- Add local RBAC/SSO so only authorised MSP technicians can open client tenants or approve changes.
- Add CSRF protection to all mutation forms before Internet exposure.
- Add explicit customer/technician approval workflow if used across a larger team.
- Keep remediation in report-only/staged mode first, followed by validation and a separate enforcement step.

## Reports

The **proposal report** uses the latest assessment and ranks identified changes. The **completion report** requires at least two scans: the earlier scan is treated as the baseline, and the latest scan is treated as the post-change result. It includes the change audit trail since the baseline.

Generate sample PDFs locally:

```bash
python scripts/sample_reports.py
```

## Current included automatic remediations

- Block legacy authentication - creates a Conditional Access policy in report-only mode.
- Require MFA for all users - creates a Conditional Access policy in report-only mode.

Other findings deliberately remain recommendation-only until a safe, well-tested API handler is implemented. This prevents a generic Secure Score action from making a destructive tenant change.

## Extending the recommendation engine

Add classifications to `app/services/recommendations.py`, then add a matching handler to `app/services/remediation.py` only when:

1. the Microsoft Graph v1.0 API supports it;
2. before-state can be captured;
3. rollback is understood;
4. licensing prerequisites can be detected or clearly shown;
5. the action can be staged or safely validated.
