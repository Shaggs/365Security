from fastapi.testclient import TestClient
from app.auth.passwords import hash_password
from app.core.db import Base, SessionLocal, engine
from app.core.security_models import AppSession, AuditEvent, User
from app.main import app
from app.core.config import settings

def _assert_test_database():
    # CRITICAL SAFETY GUARD:
    # This test creates/drops schema objects. Never allow it to run against
    # PostgreSQL or the live application database.
    if not settings.database_url.startswith("sqlite:"):
        raise RuntimeError(
            "REFUSING TO RUN DESTRUCTIVE TEST AGAINST NON-SQLITE DATABASE: "
            + settings.database_url.split("@")[-1]
        )

def setup_module():
    _assert_test_database()
    Base.metadata.create_all(engine)

def teardown_module():
    _assert_test_database()
    Base.metadata.drop_all(engine)

def test_login_csrf_rbac_and_write_freeze(monkeypatch):
    monkeypatch.setattr(settings, 'graph_writes_enabled', False)
    db=SessionLocal(); admin=User(email="admin@example.test",display_name="Admin",password_hash=hash_password("test-password-long-123"),role="ADMIN",must_change_password=False); db.add(admin); db.commit(); db.close()
    client=TestClient(app)
    response=client.get("/",follow_redirects=False); assert response.status_code==303 and response.headers["location"]=="/login"
    response=client.post("/login",data={"email":"admin@example.test","password":"test-password-long-123"},follow_redirects=False); assert response.status_code==303
    assert client.get("/").status_code==200
    assert client.post("/tenant/1/harden-now").status_code==403
    db=SessionLocal()
    session = (
        db.query(AppSession)
        .filter(AppSession.revoked_at.is_(None))
        .order_by(AppSession.created_at.desc())
        .first()
    )
    assert session is not None
    csrf=session.csrf_secret
    db.close()

    response=client.post(
        "/tenant/1/harden-now",
        data={"csrf_token":csrf},
    )
    assert response.status_code==503
    db=SessionLocal(); assert db.query(AuditEvent).filter(AuditEvent.action=="LOGIN",AuditEvent.status=="SUCCESS").count()==1; db.close()
