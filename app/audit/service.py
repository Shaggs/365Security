import uuid
from sqlalchemy.orm import Session
from app.core.security_models import AuditEvent

SENSITIVE_KEYS = {"access_token", "refresh_token", "client_secret", "password", "passwordprofile", "authorization"}

def redact(value):
    if isinstance(value, dict):
        return {k: "[REDACTED]" if k.lower() in SENSITIVE_KEYS else redact(v) for k, v in value.items()}
    if isinstance(value, list): return [redact(v) for v in value]
    return value

def record(db: Session, *, action: str, status: str, actor_user_id=None, tenant_id=None,
           operation_id=None, correlation_id=None, target_type=None, target_id=None,
           before=None, requested=None, resulting=None, graph_response=None,
           verification=None, error=None, ip_address=None, user_agent=None):
    event = AuditEvent(
        correlation_id=correlation_id or str(uuid.uuid4()), operation_id=operation_id,
        actor_user_id=actor_user_id, tenant_id_fk=tenant_id, action=action,
        target_type=target_type, target_id=str(target_id) if target_id is not None else None,
        before_state=redact(before or {}), requested_state=redact(requested or {}),
        resulting_state=redact(resulting or {}), status=status,
        graph_response=redact(graph_response or {}), verification_result=redact(verification or {}),
        error_message=str(error)[:4000] if error else None, ip_address=ip_address,
        user_agent=(user_agent or "")[:500] or None,
    )
    db.add(event)
    return event
