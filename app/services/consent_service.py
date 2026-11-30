import json
import logging
import math
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.constants import MAX_PAGE_SIZE, AuditAction, ConsentStatus, OfferStatus
from app.core.security import decrypt_data, sanitize_log_value
from app.models.models import AuditLog, ConsentGrant, Offer, User
from app.schemas.consent import (
    AccessHistoryItem,
    ConsentGrantResponse,
    CreateConsentRequest,
    OfferConsentsResponse,
    SharedOfferListItem,
    SharedOfferListResponse,
    SharedOfferResponse,
)

logger = logging.getLogger("offertrust")


def create_consent(
    db: Session,
    offer_id: int,
    req: CreateConsentRequest,
    current_user: User,
    request: Request,
) -> ConsentGrantResponse:
    """
    Create a time-bound, field-granular consent grant.
    - Restricted to the offer's candidate owner (404 on mismatch)
    - Restricted to VERIFIED offers only (409 otherwise)
    - Rejects empty allowed_fields
    """
    offer = db.query(Offer).filter(Offer.id == offer_id).first()
    if not offer or offer.candidate_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Offer not found.")

    if offer.status != OfferStatus.VERIFIED.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Only verified offers can be shared. Current status is '{offer.status}'.",
        )

    # Check if grantee already has an active account or company
    grantee_user = db.query(User).filter(User.email == req.grantee_email).first()
    grantee_company_id = grantee_user.company_id if grantee_user else None

    purpose = sanitize_log_value(req.purpose, max_len=255) or "Compensation & employment verification"
    grant = ConsentGrant(
        candidate_id=current_user.id,
        grantee_email=req.grantee_email.lower(),
        grantee_user_id=grantee_user.id if grantee_user else None,
        grantee_company_id=grantee_company_id,
        offer_id=offer.id,
        status=ConsentStatus.GRANTED.value,
        allowed_fields_json=json.dumps(req.allowed_fields),
        allow_compensation_view=any(f in req.allowed_fields for f in ("ctc", "base_salary", "variable_pay")),
        purpose=purpose,
        one_time=bool(req.one_time),
        expires_at=req.expires_at,
    )
    db.add(grant)
    db.commit()
    db.refresh(grant)

    # Audit log
    record_audit_log(
        db=db,
        action=AuditAction.CONSENT_GRANT.value,
        resource_type="consent",
        resource_id=str(grant.id),
        actor_id=current_user.id,
        payload={
            "offer_id": offer.id,
            "grantee_email": grant.grantee_email,
            "allowed_fields": req.allowed_fields,
            "purpose": purpose,
            "one_time": bool(req.one_time),
            "expires_at": req.expires_at.isoformat(),
        },
        request=request,
    )

    return ConsentGrantResponse(
        id=grant.id,
        offer_id=grant.offer_id,
        candidate_id=grant.candidate_id,
        grantee_email=grant.grantee_email,
        allowed_fields=req.allowed_fields,
        purpose=grant.purpose,
        one_time=grant.one_time,
        status=grant.status,
        expires_at=grant.expires_at,
        revoked_at=grant.revoked_at,
        created_at=grant.created_at,
    )


def revoke_consent(
    db: Session,
    consent_id: int,
    current_user: User,
    request: Request,
) -> None:
    """Revoke a candidate's consent grant immediately. Non-owners receive 404."""
    grant = db.query(ConsentGrant).filter(
        ConsentGrant.id == consent_id,
        ConsentGrant.candidate_id == current_user.id,
    ).first()

    if not grant:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Consent grant not found.")

    grant.revoked_at = datetime.now(UTC)
    grant.status = ConsentStatus.REVOKED.value
    db.commit()

    record_audit_log(
        db=db,
        action=AuditAction.CONSENT_REVOKE.value,
        resource_type="consent",
        resource_id=str(grant.id),
        actor_id=current_user.id,
        payload={"offer_id": grant.offer_id, "grantee_email": grant.grantee_email},
        request=request,
    )


def get_offer_consents(
    db: Session,
    offer_id: int,
    current_user: User,
) -> OfferConsentsResponse:
    """List all consent grants and access history for an offer (Owner candidate only)."""
    offer = db.query(Offer).filter(Offer.id == offer_id).first()
    if not offer or offer.candidate_id != current_user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Offer not found.")

    grants = db.query(ConsentGrant).filter(ConsentGrant.offer_id == offer_id).all()
    grant_responses = []
    for g in grants:
        fields = []
        try:
            fields = json.loads(g.allowed_fields_json)
        except Exception:
            pass
        grant_responses.append(
            ConsentGrantResponse(
                id=g.id,
                offer_id=g.offer_id,
                candidate_id=g.candidate_id,
                grantee_email=g.grantee_email,
                allowed_fields=fields,
                purpose=g.purpose,
                one_time=bool(g.one_time),
                status=g.status,
                expires_at=g.expires_at,
                revoked_at=g.revoked_at,
                created_at=g.created_at,
            )
        )

    # Fetch access history from AuditLog
    audit_logs = db.query(AuditLog).filter(
        AuditLog.resource_type == "consent_access",
        AuditLog.resource_id == str(offer_id),
        AuditLog.action == AuditAction.CONSENT_VIEW.value,
    ).order_by(AuditLog.created_at.desc()).all()

    access_history = []
    for log in audit_logs:
        viewed_by = "unknown"
        fields_acc = []
        if log.payload_json:
            try:
                data = json.loads(log.payload_json)
                viewed_by = data.get("viewed_by", "unknown")
                fields_acc = data.get("fields", [])
            except Exception:
                pass
        access_history.append(
            AccessHistoryItem(
                viewed_by_email=viewed_by,
                viewed_at=log.created_at,
                fields_accessed=fields_acc,
            )
        )

    return OfferConsentsResponse(
        offer_id=offer_id,
        grants=grant_responses,
        access_history=access_history,
    )


def get_shared_offer_fields(
    db: Session,
    offer_id: int,
    current_user: User,
    request: Request,
) -> SharedOfferResponse:
    """
    Retrieve shared offer details:
    - Grantee match by email
    - Active unexpired and unrevoked grant required
    - Default deny: 404 on any failure
    - Returns ONLY allowed fields decrypted on the fly
    - Writes immutable access log
    """
    now = datetime.now(UTC)
    user_email = current_user.email.lower()

    grant = db.query(ConsentGrant).filter(
        ConsentGrant.offer_id == offer_id,
        ConsentGrant.grantee_email == user_email,
        ConsentGrant.status == ConsentStatus.GRANTED.value,
        ConsentGrant.revoked_at.is_(None),
    ).first()

    # Verify grant existence and expiry
    if not grant:
        record_audit_log(
            db=db,
            action=AuditAction.CONSENT_VIEW_DENIED.value,
            resource_type="consent_access",
            resource_id=str(offer_id),
            actor_id=current_user.id,
            payload={"reason": "no_active_grant", "grantee": user_email},
            request=request,
        )
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Shared offer not found.")

    exp = grant.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=UTC)

    if exp <= now:
        record_audit_log(
            db=db,
            action=AuditAction.CONSENT_VIEW_DENIED.value,
            resource_type="consent_access",
            resource_id=str(offer_id),
            actor_id=current_user.id,
            payload={"reason": "grant_expired", "grantee": user_email},
            request=request,
        )
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Shared offer not found.")

    offer = db.query(Offer).filter(Offer.id == offer_id).first()
    if not offer or offer.status != OfferStatus.VERIFIED.value:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Shared offer not found.")

    # Parse allowed fields
    allowed_fields: list[str] = []
    try:
        allowed_fields = json.loads(grant.allowed_fields_json)
    except Exception:
        pass

    # Decrypt extracted data
    extracted_dict = {}
    if offer.extracted_json_encrypted:
        try:
            decrypted = decrypt_data(offer.extracted_json_encrypted)
            extracted_dict = json.loads(decrypted)
        except Exception as exc:
            logger.warning(
                "Could not decrypt or parse stored encrypted data for offer_id=%s consent_grant_id=%s (%s); "
                "sharing only non-encrypted fields. This usually means ENCRYPTION_KEY changed or the data is corrupted.",
                offer.id,
                grant.id,
                type(exc).__name__,
            )
            extracted_dict = {}

    # Build strictly filtered payload
    filtered_payload: dict[str, Any] = {}
    field_mapping = {
        "company_name": extracted_dict.get("company_name") or offer.company_name,
        "role": extracted_dict.get("role") or offer.job_title,
        "location": extracted_dict.get("location") or offer.location,
        "ctc": extracted_dict.get("ctc"),
        "base_salary": extracted_dict.get("base_salary"),
        "variable_pay": extracted_dict.get("variable_pay"),
        "joining_date": extracted_dict.get("joining_date"),
    }

    for f in allowed_fields:
        if f in field_mapping:
            filtered_payload[f] = field_mapping[f]

    # Enforce single-use consent by revoking immediately after consumption
    one_time_consumed = False
    if grant.one_time:
        grant.revoked_at = now
        grant.status = ConsentStatus.REVOKED.value
        one_time_consumed = True

    # Write access log entry (and commit one-time consumption atomically if applicable)
    record_audit_log(
        db=db,
        action=AuditAction.CONSENT_VIEW.value,
        resource_type="consent_access",
        resource_id=str(offer.id),
        actor_id=current_user.id,
        payload={
            "viewed_by": user_email,
            "grant_id": grant.id,
            "fields": allowed_fields,
            "one_time_consumed": one_time_consumed,
        },
        request=request,
    )

    return SharedOfferResponse(
        offer_id=offer.id,
        purpose=grant.purpose,
        one_time=bool(grant.one_time),
        fields=filtered_payload,
    )


def list_offers_shared_with_me(
    db: Session,
    current_user: User,
    page: int = 1,
    page_size: int = 10,
) -> SharedOfferListResponse:
    """Paginated list of active offers shared with the current authenticated user."""
    now = datetime.now(UTC)
    user_email = current_user.email.lower()
    page = max(1, page)
    page_size = min(max(1, page_size), MAX_PAGE_SIZE)

    query = db.query(ConsentGrant).filter(
        ConsentGrant.grantee_email == user_email,
        ConsentGrant.status == ConsentStatus.GRANTED.value,
        ConsentGrant.revoked_at.is_(None),
        ConsentGrant.expires_at > now,
    )

    total = query.count()
    total_pages = math.ceil(total / page_size) if total > 0 else 1

    grants = (
        query.order_by(ConsentGrant.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    items = []
    for g in grants:
        allowed = []
        try:
            allowed = json.loads(g.allowed_fields_json)
        except Exception:
            pass
        items.append(
            SharedOfferListItem(
                offer_id=g.offer_id,
                grant_id=g.id,
                allowed_fields=allowed,
                purpose=g.purpose,
                one_time=bool(g.one_time),
                expires_at=g.expires_at,
            )
        )

    return SharedOfferListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )
