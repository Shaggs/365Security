from pathlib import Path

def test_tenant_uses_real_audit_events():
    assert 'db.query(AuditEvent)' in Path('app/api/routes.py').read_text()
    assert 'Recent audit activity' in Path('app/templates/tenant.html').read_text()

def test_readiness_safe_potential_is_exposed():
    s=Path('app/services/tenant_intelligence.py').read_text()
    assert 'safePotentialScore' in s and 'safePotentialGain' in s

def test_old_cost_and_report_only_ui_removed():
    s=Path('app/templates/tenant.html').read_text()
    assert '<th>Cost</th>' not in s
    assert 'Create report-only fix' not in s
    assert 'Score Opportunity' in s
    assert 'Licence Requirement' in s

def test_admin_audit_has_filters_and_name_maps():
    s=Path('app/admin/routes.py').read_text(); t=Path('app/templates/audit.html').read_text()
    assert 'user_map' in s and 'tenant_map' in s and 'correlation_id' in t
