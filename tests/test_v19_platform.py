from types import SimpleNamespace

from app.main import app
from app.services.reports import assessment_pdf, completion_pdf, proposal_pdf


def methods_for(path):
    for route in app.routes:
        if getattr(route, "path", None) == path:
            return set(getattr(route, "methods", set()))
    return set()


def fake_scan(percent=50.0):
    return SimpleNamespace(
        id=1,
        percent=percent,
        secure_score=50.0,
        max_score=100.0,
        active_users=10,
        created_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
        payload={
            "tenantIntelligence": {
                "readiness": {"score": 60.0, "maturity": "IMPROVING"},
                "users": {"licensedMembers": 8, "blockedMembers": 2},
                "authentication": {"mfaPercent": 75.0},
                "conditionalAccess": {"enabled": 3, "reportOnly": 0},
                "devices": {"managed": 6, "total": 7},
            }
        },
    )


def fake_tenant():
    return SimpleNamespace(display_name="Example Tenant", primary_domain="example.test", tenant_id="tenant-id")


def fake_finding():
    return SimpleNamespace(
        priority="QUICK WIN",
        title="Require strong authentication",
        possible_gain=5.0,
        cost_band="No additional cost",
        effort="LOW",
        rationale="Reduces account takeover risk.",
        action_key="",
    )


def test_report_generation_routes_are_post_only():
    assert methods_for("/tenant/{tenant_id}/reports/assessment") == {"POST"}
    assert methods_for("/tenant/{tenant_id}/reports/proposal") == {"POST"}
    assert methods_for("/tenant/{tenant_id}/reports/completion") == {"POST"}


def test_report_history_and_download_remain_get():
    assert "GET" in methods_for("/tenant/{tenant_id}/reports")
    assert "GET" in methods_for("/report/artifact/{artifact_id}/download")


def test_three_report_types_render_real_pdfs():
    tenant = fake_tenant()
    before = fake_scan(50.0)
    after = fake_scan(65.0)
    finding = fake_finding()
    change = SimpleNamespace(
        action_key="MFA",
        status="APPLIED",
        requested_by="admin@example.test",
        result_message="Verified",
        after_state={"enabled": True},
    )

    a = assessment_pdf(tenant, before, [finding])
    p = proposal_pdf(tenant, before, [finding])
    c = completion_pdf(tenant, before, after, [finding], [change])

    assert a.startswith(b"%PDF")
    assert p.startswith(b"%PDF")
    assert c.startswith(b"%PDF")
    assert a != p
    assert p != c


def test_admin_routes_are_not_public():
    from app.auth.middleware import PUBLIC
    assert not any(str(p).startswith("/admin") for p in PUBLIC)
