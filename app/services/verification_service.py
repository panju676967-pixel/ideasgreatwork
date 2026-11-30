import hashlib
import hmac
import json
import math
from datetime import UTC, datetime
from pathlib import Path

from fastapi import HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.config import settings
from app.core.constants import MAX_PAGE_SIZE, AuditAction, OfferStatus, UserRole
from app.core.hashing import compute_sha256, compute_simhash, get_simhash_bands
from app.core.security import encrypt_data
from app.models.models import BlacklistEntry, Company, Offer, User, Verification
from app.schemas.verification import (
    HRQueueOfferItem,
    HRQueueResponse,
    VerificationResponse,
)
from app.services.ai_extractor import extract_offer_metadata
from app.services.extraction import (
    IMAGE_MIME_TYPES,
    OcrUnavailableError,
    extract_image_text,
    extract_text_from_file,
)
from app.services.fraud_detection import evaluate_offer_fraud
from app.services.offer_service import OCR_NO_TEXT_MESSAGE, OCR_UNAVAILABLE_MESSAGE, sanitize_filename


def compute_verification_stamp(
    file_sha256: str,
    hr_user_id: int,
    decision: str,
    timestamp_str: str,
) -> str:
    """Compute a tamper-evident HMAC-SHA256 signature over verification parameters."""
    message = f"{file_sha256}:{hr_user_id}:{decision}:{timestamp_str}".encode()
    secret = settings.VERIFICATION_SECRET.encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def verify_hmac_stamp(
    file_sha256: str,
    hr_user_id: int,
    decision: str,
    timestamp_str: str,
    stamp: str,
) -> bool:
    """Recompute and verify HMAC stamp integrity using constant-time comparison."""
    if not (file_sha256 and hr_user_id and decision and timestamp_str and stamp):
        return False
    expected = compute_verification_stamp(file_sha256, hr_user_id, decision, timestamp_str)
    return hmac.compare_digest(expected, stamp)


def verify_offer_by_hr(
    db: Session,
    offer_id: int,
    decision: str,
    note: str | None,
    current_user: User,
    request: Request,
) -> Verification:
    """
    Execute HR decision on an offer:
    - Verifies HR/Company Admin belongs to the same company as the offer
    - Rejects candidate attempts with 403
    - Rejects foreign HR attempts with 404
    - Prevents re-deciding an already finalized offer (409)
    - Rejects verification for blacklisted companies (409)
    - Records tamper-evident HMAC stamp and immutable audit log
    """
    # 1. Role enforcement
    if current_user.role not in (UserRole.HR.value, UserRole.COMPANY_ADMIN.value):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Candidates and unauthorized roles cannot verify offers.",
        )

    offer = db.query(Offer).filter(Offer.id == offer_id).first()
    if not offer:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Offer not found.",
        )

    # 2. Company match enforcement (return 404 on mismatch to prevent enumeration)
    if not current_user.company_id or not offer.company_id or offer.company_id != current_user.company_id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Offer not found.",
        )

    # 3. Already decided check
    if offer.status in (OfferStatus.VERIFIED.value, OfferStatus.REJECTED.value):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Offer has already been finalized with status '{offer.status}'.",
        )

    # 4. Blacklisted company check (select identifier column only)
    active_blacklist = db.query(BlacklistEntry.identifier).filter(
        BlacklistEntry.is_active.is_(True),
        BlacklistEntry.status == "active",
    ).all()
    company = db.query(Company).filter(Company.id == offer.company_id).first()
    comp_terms = [offer.company_name.lower()]
    if company:
        comp_terms.append(company.name.lower())
        if company.domain:
            comp_terms.append(company.domain.lower())

    for (raw_ident,) in active_blacklist:
        ident = raw_ident.lower()
        if any(term in ident or ident in term for term in comp_terms):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot verify offers for an organization with an active fraud blacklist entry.",
            )

    # 5. Apply decision
    now = datetime.now(UTC)
    now_iso = now.isoformat()
    stamp = compute_verification_stamp(offer.file_sha256, current_user.id, decision, now_iso)

    if decision == "confirm":
        offer.status = OfferStatus.VERIFIED.value
        verif_status = "authentic"
    else:
        offer.status = OfferStatus.REJECTED.value
        verif_status = "fraudulent"

    verification = Verification(
        offer_id=offer.id,
        verified_by_user_id=current_user.id,
        company_id=offer.company_id,
        status=verif_status,
        decision=decision,
        notes=note,
        hmac_stamp=stamp,
        timestamp_iso=now_iso,
        verified_at=now,
    )
    db.add(verification)
    db.commit()
    db.refresh(verification)

    # 6. Audit log
    record_audit_log(
        db=db,
        action=AuditAction.OFFER_VERIFY.value,
        resource_type="offer",
        resource_id=str(offer.id),
        actor_id=current_user.id,
        payload={
            "decision": decision,
            "verification_id": verification.id,
            "hmac_stamp": stamp,
            "status": offer.status,
        },
        request=request,
    )

    return verification


def get_verification_record(
    db: Session,
    offer_id: int,
    current_user: User,
) -> VerificationResponse:
    """Retrieve verification record and dynamically evaluate HMAC stamp validity."""
    offer = db.query(Offer).filter(Offer.id == offer_id).first()
    if not offer:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Offer not found.")

    # Permissions: owner, company HR, or admin
    is_owner = (current_user.id == offer.candidate_id)
    is_company_hr = (
        current_user.role in (UserRole.HR.value, UserRole.COMPANY_ADMIN.value)
        and current_user.company_id is not None
        and offer.company_id is not None
        and current_user.company_id == offer.company_id
    )
    is_admin = (current_user.role == UserRole.ADMIN.value)

    if not (is_owner or is_company_hr or is_admin):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Offer not found.")

    verif = db.query(Verification).filter(Verification.offer_id == offer_id).first()
    if not verif:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Verification record not found.")

    # Dynamically recompute stamp validity
    stamp_valid = verify_hmac_stamp(
        file_sha256=offer.file_sha256,
        hr_user_id=verif.verified_by_user_id or 0,
        decision=verif.decision or ("confirm" if verif.status == "authentic" else "reject"),
        timestamp_str=verif.timestamp_iso or (verif.verified_at.isoformat() if verif.verified_at else ""),
        stamp=verif.hmac_stamp or "",
    )

    response = VerificationResponse.model_validate(verif)
    response.stamp_valid = stamp_valid
    return response


def get_company_hr_queue(
    db: Session,
    current_user: User,
    page: int = 1,
    page_size: int = 10,
) -> HRQueueResponse:
    """Retrieve paginated pending offers for the authenticated HR's company."""
    if current_user.role not in (UserRole.HR.value, UserRole.COMPANY_ADMIN.value) or not current_user.company_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access restricted to authorized HR representatives.",
        )

    page = max(1, page)
    page_size = min(max(1, page_size), MAX_PAGE_SIZE)

    from sqlalchemy.orm import defer

    query = (
        db.query(Offer)
        .filter(
            Offer.company_id == current_user.company_id,
            Offer.status == OfferStatus.PENDING.value,
        )
        .options(
            defer(Offer.raw_extracted_text),
            defer(Offer.encrypted_compensation),
            defer(Offer.extracted_json_encrypted),
        )
    )

    total = query.count()
    total_pages = math.ceil(total / page_size) if total > 0 else 1

    offers = (
        query.order_by(Offer.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    items = []
    for o in offers:
        signals = None
        if o.analysis_json:
            try:
                analysis = json.loads(o.analysis_json)
                signals = analysis.get("signals")
            except Exception:
                pass

        items.append(
            HRQueueOfferItem(
                id=o.id,
                candidate_id=o.candidate_id,
                company_name=o.company_name,
                job_title=o.job_title,
                status=o.status,
                file_name=o.file_name,
                file_size_bytes=o.file_size_bytes,
                file_sha256=o.file_sha256,
                trust_score=o.trust_score,
                verdict=o.verdict,
                signals=signals,
                created_at=o.created_at,
            )
        )

    return HRQueueResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def issue_offer_by_hr(
    db: Session,
    candidate_email: str,
    file_path: Path,
    file_bytes: bytes,
    mime_type: str,
    file_size_bytes: int,
    original_filename: str,
    note: str | None,
    current_user: User,
    request: Request,
) -> Offer:
    """
    Allow an authenticated HR/Company Admin to issue an official pre-verified offer
    letter to a registered candidate with Fernet encryption and HMAC-SHA256 attestation.
    """
    if current_user.role not in (UserRole.HR.value, UserRole.COMPANY_ADMIN.value) or not current_user.company_id:
        file_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only verified company HR representatives can issue official offers.",
        )

    company = db.query(Company).filter(Company.id == current_user.company_id).first()
    if not company:
        file_path.unlink(missing_ok=True)
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Issuing company not found.")

    active_blacklist = db.query(BlacklistEntry.identifier).filter(
        BlacklistEntry.is_active.is_(True),
        BlacklistEntry.status == "active",
    ).all()
    comp_terms = [company.name.lower()]
    if company.domain:
        comp_terms.append(company.domain.lower())
    for (raw_ident,) in active_blacklist:
        ident = raw_ident.lower()
        if any(term in ident or ident in term for term in comp_terms):
            file_path.unlink(missing_ok=True)
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot issue offers for an organization with an active fraud blacklist entry.",
            )

    candidate = db.query(User).filter(
        User.email == candidate_email.strip().lower(),
        User.role == UserRole.CANDIDATE.value,
        User.is_active.is_(True),
    ).first()
    if not candidate:
        file_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target candidate account not found.",
        )

    sha256_hash = compute_sha256(file_bytes)
    if mime_type in IMAGE_MIME_TYPES:
        try:
            extracted_text = extract_image_text(file_path)
        except OcrUnavailableError:
            file_path.unlink(missing_ok=True)
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=OCR_UNAVAILABLE_MESSAGE,
            ) from None
        if not extracted_text.strip():
            file_path.unlink(missing_ok=True)
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=OCR_NO_TEXT_MESSAGE,
            )
    else:
        extracted_text = extract_text_from_file(file_path, mime_type)

    simhash_fingerprint = compute_simhash(extracted_text)
    b0, b1, b2, b3 = get_simhash_bands(simhash_fingerprint)
    extracted_data, confidence, method = extract_offer_metadata(extracted_text)

    comp_terms_json = {
        "ctc": extracted_data.ctc,
        "base_salary": extracted_data.base_salary,
        "variable_pay": extracted_data.variable_pay,
    }
    encrypted_comp = encrypt_data(json.dumps(comp_terms_json))
    encrypted_json = encrypt_data(extracted_data.model_dump_json())

    offer = Offer(
        candidate_id=candidate.id,
        company_id=company.id,
        company_name=company.name,
        job_title=extracted_data.role or "Offer Recipient",
        location=extracted_data.location,
        status=OfferStatus.VERIFIED.value,
        file_sha256=sha256_hash,
        simhash=simhash_fingerprint,
        simhash_band_0=b0,
        simhash_band_1=b1,
        simhash_band_2=b2,
        simhash_band_3=b3,
        file_name=sanitize_filename(original_filename),
        file_path=str(file_path),
        mime_type=mime_type,
        file_size_bytes=file_size_bytes,
        raw_extracted_text=None,
        extracted_data_json=None,
        encrypted_compensation=encrypted_comp,
        extracted_json_encrypted=encrypted_json,
        extraction_method=method,
        extraction_confidence=confidence,
    )
    db.add(offer)
    db.flush()

    analysis = evaluate_offer_fraud(offer, extracted_data, extracted_text, db)
    offer.trust_score = analysis.trust_score
    offer.verdict = analysis.verdict
    offer.analysis_json = json.dumps(analysis.to_dict())

    now = datetime.now(UTC)
    now_iso = now.isoformat()
    stamp = compute_verification_stamp(sha256_hash, current_user.id, "confirm", now_iso)
    verification = Verification(
        offer_id=offer.id,
        verified_by_user_id=current_user.id,
        company_id=company.id,
        status="authentic",
        decision="confirm",
        notes=note or "Directly issued and attested by verified corporate HR.",
        hmac_stamp=stamp,
        timestamp_iso=now_iso,
        verified_at=now,
    )
    db.add(verification)
    db.commit()
    db.refresh(offer)

    record_audit_log(
        db=db,
        action=AuditAction.OFFER_ISSUED_BY_HR.value,
        resource_type="offer",
        resource_id=str(offer.id),
        actor_id=current_user.id,
        payload={
            "candidate_id": candidate.id,
            "company_id": company.id,
            "hmac_stamp": stamp,
            "sha256": sha256_hash,
        },
        request=request,
    )
    return offer
