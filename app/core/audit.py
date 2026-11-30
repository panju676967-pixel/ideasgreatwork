"""Append-only, SHA-256 hash-chained audit logging with integrity verification."""

import hashlib
import json
from typing import Any

from fastapi import Request
from sqlalchemy.orm import Session

from app.core.limiter import get_client_ip
from app.core.security import sanitize_log_value
from app.models.models import AuditLog

GENESIS_AUDIT_HASH = "0" * 64


def _compute_audit_entry_hash(
    *,
    prev_hash: str,
    action: str,
    resource_type: str,
    resource_id: str | None,
    actor_id: int | None,
    payload_json: str | None,
) -> str:
    """Compute a deterministic SHA-256 chain hash binding an entry to its predecessor."""
    canonical = "|".join(
        [
            prev_hash,
            action,
            resource_type,
            resource_id or "",
            str(actor_id) if actor_id is not None else "",
            payload_json or "",
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def record_audit_log(
    db: Session,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    actor_id: int | None = None,
    payload: dict[str, Any] | None = None,
    request: Request | None = None,
    *,
    commit: bool = True,
) -> AuditLog:
    """
    Record an append-only, hash-chained audit log entry.
    Set commit=False when the caller wants to commit multiple updates in one transaction.
    """
    ip_address: str | None = None
    user_agent: str | None = None

    if request:
        ip_address = get_client_ip(request)
        raw_ua = request.headers.get("user-agent")
        user_agent = sanitize_log_value(raw_ua, max_len=512) if raw_ua else None

    payload_json = json.dumps(payload, sort_keys=True) if payload else None
    res_id_str = str(resource_id) if resource_id is not None else None

    last_hash = (
        db.query(AuditLog.entry_hash)
        .order_by(AuditLog.id.desc())
        .limit(1)
        .scalar()
    )
    prev_hash = str(last_hash) if last_hash else GENESIS_AUDIT_HASH
    entry_hash = _compute_audit_entry_hash(
        prev_hash=prev_hash,
        action=action,
        resource_type=resource_type,
        resource_id=res_id_str,
        actor_id=actor_id,
        payload_json=payload_json,
    )

    audit_entry = AuditLog(
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=res_id_str,
        ip_address=ip_address,
        user_agent=user_agent,
        payload_json=payload_json,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(audit_entry)
    if commit:
        db.commit()
    else:
        db.flush()
    return audit_entry


def verify_audit_log_chain(db: Session) -> tuple[bool, int]:
    """
    Walk the audit log in insertion order and verify every hash-chain link.
    Streams rows in batches so memory stays bounded on large audit tables.
    Returns (is_valid, verified_count_or_failing_id).
    """
    expected_prev = GENESIS_AUDIT_HASH
    count = 0
    for entry in db.query(AuditLog).order_by(AuditLog.id.asc()).yield_per(500):
        if entry.prev_hash != expected_prev:
            return False, entry.id
        recomputed = _compute_audit_entry_hash(
            prev_hash=entry.prev_hash or "",
            action=entry.action,
            resource_type=entry.resource_type,
            resource_id=entry.resource_id,
            actor_id=entry.actor_id,
            payload_json=entry.payload_json,
        )
        if entry.entry_hash != recomputed:
            return False, entry.id
        expected_prev = entry.entry_hash or ""
        count += 1
    return True, count
