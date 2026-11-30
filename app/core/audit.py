import json
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.core.limiter import get_client_ip
from app.models.models import AuditLog


def record_audit_log(
    db: Session,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    actor_id: int | None = None,
    payload: dict[str, Any] | None = None,
    request: Request | None = None,
) -> AuditLog:
    """Record an immutable audit log entry."""
    ip_address = None
    user_agent = None

    if request:
        ip_address = get_client_ip(request)
        user_agent = request.headers.get("user-agent")

    payload_json = json.dumps(payload) if payload else None

    audit_entry = AuditLog(
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        ip_address=ip_address,
        user_agent=user_agent,
        payload_json=payload_json,
    )
    db.add(audit_entry)
    db.commit()
    db.refresh(audit_entry)
    return audit_entry
