import json
import logging
import math
import re
import uuid
from pathlib import Path

from fastapi import HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.config import settings
from app.core.constants import AuditAction, OfferStatus, UserRole
from app.core.hashing import compute_sha256, compute_simhash, get_simhash_bands
from app.core.security import decrypt_data, encrypt_data
from app.models.models import BlacklistEntry, Company, Offer, User
from app.schemas.offer import (
    ExtractedOfferData,
    OfferDetailResponse,
    OfferListResponse,
    OfferResponse,
)
from app.services.ai_extractor import extract_offer_metadata
from app.services.extraction import (
    IMAGE_MIME_TYPES,
    OcrUnavailableError,
    extract_image_text,
    extract_text_from_file,
    validate_file_magic_bytes,
)
from app.services.fraud_detection import FraudAnalysisResult, evaluate_offer_fraud

logger = logging.getLogger("offertrust")

OCR_UNAVAILABLE_MESSAGE = (
    "Reading text from images is not available on this server right now. "
    "Please upload a PDF or a text file instead."
)
OCR_NO_TEXT_MESSAGE = (
    "We could not read any text from this image. "
    "Please upload a clearer, larger image, or a PDF or text file."
)


def _warn_decrypt_failure(offer_id: int, exc: Exception) -> None:
    """Log (never hide) a failure to read an offer's encrypted data. Logs only the id and error class."""
    logger.warning(
        "Could not decrypt or parse stored encrypted data for offer_id=%s (%s); continuing without it. "
        "This usually means ENCRYPTION_KEY changed or the stored data is corrupted.",
        offer_id,
        type(exc).__name__,
    )


def sanitize_filename(filename: str) -> str:
    """Sanitize original filename removing path traversals and illegal characters."""
    base = Path(filename).name
    sanitized = re.sub(r"[^a-zA-Z0-9_.-]", "_", base)
    return sanitized or "offer_document"


async def save_uploaded_file_stream(file: UploadFile) -> tuple[Path, bytes, str, int]:
    """
    Stream uploaded file content with hard 5 MB size cap.
    Validates magic bytes from the initial chunk and writes to uploads/ directory.
    Raises:
    - 413 if file exceeds MAX_UPLOAD_SIZE_BYTES (5 MB)
    - 415 if magic bytes mismatch declared extension
    """
    upload_dir = Path(settings.UPLOAD_DIR)
    upload_dir.mkdir(parents=True, exist_ok=True)

    sanitized = sanitize_filename(file.filename or "offer_upload")
    ext = Path(sanitized).suffix.lower()
    unique_filename = f"{uuid.uuid4().hex}{ext}"
    target_path = upload_dir / unique_filename

    total_bytes = 0
    all_chunks = bytearray()
    first_chunk = True
    detected_mime = ""

    chunk_size = 64 * 1024  # 64 KB chunks
    with open(target_path, "wb") as f_out:
        while True:
            chunk = await file.read(chunk_size)
            if not chunk:
                break

            total_bytes += len(chunk)
            if total_bytes > settings.MAX_UPLOAD_SIZE_BYTES:
                f_out.close()
                target_path.unlink(missing_ok=True)
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail=f"File exceeds maximum allowed upload size of {settings.MAX_UPLOAD_SIZE_BYTES // (1024*1024)} MB.",
                )

            if first_chunk:
                detected_mime = validate_file_magic_bytes(chunk[:512], sanitized)
                first_chunk = False

            all_chunks.extend(chunk)
            f_out.write(chunk)

    if total_bytes == 0:
        target_path.unlink(missing_ok=True)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    return target_path, bytes(all_chunks), detected_mime, total_bytes


def run_offer_analysis(
    db: Session,
    offer: Offer,
    extracted_data: ExtractedOfferData,
    text: str,
    request: Request | None = None,
    actor_id: int | None = None,
) -> FraudAnalysisResult:
    """
    Execute explainable fraud detection on an offer, update its trust score,
    persist the analysis JSON, enforce flagged status on Likely Fake, and write audit log.
    """
    result = evaluate_offer_fraud(offer, extracted_data, text, db)

    offer.trust_score = result.trust_score
    offer.verdict = result.verdict
    offer.analysis_json = json.dumps(result.to_dict())

    if result.verdict == "Likely Fake":
        offer.status = OfferStatus.FLAGGED.value

    db.commit()
    db.refresh(offer)

    record_audit_log(
        db=db,
        action=AuditAction.OFFER_VERIFY.value,
        resource_type="offer",
        resource_id=str(offer.id),
        actor_id=actor_id or offer.candidate_id,
        payload={
            "trust_score": result.trust_score,
            "verdict": result.verdict,
            "critical_signals": result.critical_signals_triggered,
        },
        request=request,
    )

    return result


def create_offer_from_upload(
    db: Session,
    file_path: Path,
    file_bytes: bytes,
    mime_type: str,
    file_size_bytes: int,
    original_filename: str,
    candidate: User,
    request: Request,
) -> Offer:
    """
    Process uploaded offer:
    - SHA-256 exact hash & SimHash perceptual hash with 4-band index
    - Text extraction (PDF/TXT/OCR)
    - AI / rule-based extraction
    - Encrypt compensation & extracted payload with Fernet
    - Auto-run fraud analysis immediately
    - Immutable audit logging
    """
    # 1. Hashes and SimHash bands
    sha256_hash = compute_sha256(file_bytes)
    if mime_type in IMAGE_MIME_TYPES:
        # Images only: refuse clearly (and clean up) instead of analysing an empty text.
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

    # 2. Extract structured recruitment fields
    extracted_data, confidence, method = extract_offer_metadata(extracted_text)

    # 3. Match company if known
    matched_company = None
    if extracted_data.company_name and extracted_data.company_name != "Unknown Company":
        matched_company = db.query(Company).filter(
            Company.name.ilike(f"%{extracted_data.company_name}%")
        ).first()
    if not matched_company and extracted_data.hr_email and "@" in extracted_data.hr_email:
        domain = extracted_data.hr_email.split("@")[-1].lower()
        matched_company = db.query(Company).filter(Company.domain == domain).first()

    # 4. Fernet encryption for sensitive compensation details (never plaintext)
    compensation_terms = {
        "ctc": extracted_data.ctc,
        "base_salary": extracted_data.base_salary,
        "variable_pay": extracted_data.variable_pay,
    }
    encrypted_comp = encrypt_data(json.dumps(compensation_terms))
    encrypted_json = encrypt_data(extracted_data.model_dump_json())

    # 5. Persist Offer record
    offer = Offer(
        candidate_id=candidate.id,
        company_id=matched_company.id if matched_company else None,
        company_name=extracted_data.company_name,
        job_title=extracted_data.role,
        location=extracted_data.location,
        status=OfferStatus.PENDING.value,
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
        # Never store raw compensation figures in plaintext
        raw_extracted_text=None,
        extracted_data_json=None,
        encrypted_compensation=encrypted_comp,
        extracted_json_encrypted=encrypted_json,
        extraction_method=method,
        extraction_confidence=confidence,
    )
    db.add(offer)
    db.commit()
    db.refresh(offer)

    # 6. Audit log for upload
    record_audit_log(
        db=db,
        action=AuditAction.OFFER_UPLOAD.value,
        resource_type="offer",
        resource_id=str(offer.id),
        actor_id=candidate.id,
        payload={
            "file_name": offer.file_name,
            "sha256": sha256_hash,
            "simhash": simhash_fingerprint,
            "extraction_method": method,
            "confidence": confidence,
        },
        request=request,
    )

    # 7. Automatically run fraud analysis after upload
    run_offer_analysis(
        db=db,
        offer=offer,
        extracted_data=extracted_data,
        text=extracted_text,
        request=request,
        actor_id=candidate.id,
    )

    return offer


def analyze_offer_by_id(
    db: Session,
    offer_id: int,
    current_user: User,
    request: Request,
) -> tuple[Offer, FraudAnalysisResult]:
    """
    Run or re-run fraud analysis on an offer.
    Permission rules:
    - Owner (candidate who uploaded it)
    - HR of the matching company
    - Platform admin
    - All other users receive 404 (never 403, preventing enumeration).
    """
    offer = db.query(Offer).filter(Offer.id == offer_id).first()
    if not offer:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Offer not found.",
        )

    # Permission check
    is_owner = (current_user.id == offer.candidate_id)
    is_matching_hr = (
        current_user.role == UserRole.HR.value
        and current_user.company_id is not None
        and offer.company_id is not None
        and current_user.company_id == offer.company_id
    )
    is_admin = (current_user.role == UserRole.ADMIN.value)

    if not (is_owner or is_matching_hr or is_admin):
        # Return 404 to avoid leaking existence of offer ID
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Offer not found.",
        )

    # Recover extracted metadata
    extracted_data = None
    if offer.extracted_json_encrypted:
        try:
            decrypted = decrypt_data(offer.extracted_json_encrypted)
            extracted_data = ExtractedOfferData.model_validate(json.loads(decrypted))
        except Exception as exc:
            _warn_decrypt_failure(offer.id, exc)
            extracted_data = None
    if not extracted_data:
        extracted_data = ExtractedOfferData(
            company_name=offer.company_name,
            role=offer.job_title,
            location=offer.location,
        )

    # Extract text from disk if available
    text = ""
    if offer.file_path and Path(offer.file_path).exists():
        text = extract_text_from_file(Path(offer.file_path), offer.mime_type)

    result = run_offer_analysis(
        db=db,
        offer=offer,
        extracted_data=extracted_data,
        text=text,
        request=request,
        actor_id=current_user.id,
    )

    return offer, result


def is_offer_entity_blacklisted(
    db: Session,
    offer: Offer,
    extracted: ExtractedOfferData | None = None,
    active_idents: list[str] | None = None,
) -> bool:
    """Checks if the offer's company or domain has an active BlacklistEntry."""
    check_terms = []
    if offer.company_name and offer.company_name != "Unknown Company":
        check_terms.append(offer.company_name.lower())
    if extracted:
        if extracted.company_name and extracted.company_name != "Unknown Company":
            check_terms.append(extracted.company_name.lower())
        if extracted.hr_email and "@" in extracted.hr_email:
            check_terms.append(extracted.hr_email.lower())
            check_terms.append(extracted.hr_email.split("@")[-1].lower())
    if not check_terms:
        return False

    if active_idents is None:
        active_entries = db.query(BlacklistEntry.identifier).filter(
            BlacklistEntry.is_active.is_(True),
            BlacklistEntry.status == "active",
        ).all()
        active_idents = [entry[0].lower() for entry in active_entries]

    for ident in active_idents:
        if any(term in ident or ident in term for term in check_terms):
            return True
    return False


def list_candidate_offers(
    db: Session,
    candidate: User,
    page: int = 1,
    page_size: int = 10,
) -> OfferListResponse:
    """Paginated list of offers owned exclusively by the requesting candidate."""
    from sqlalchemy.orm import defer

    page = max(1, page)
    page_size = min(max(1, page_size), 50)

    # Exclude heavy text blobs and encrypted compensation payloads for fast list views
    query = (
        db.query(Offer)
        .filter(Offer.candidate_id == candidate.id)
        .options(
            defer(Offer.raw_extracted_text),
            defer(Offer.encrypted_compensation),
            defer(Offer.extracted_json_encrypted),
            defer(Offer.analysis_json),
        )
    )
    total = query.count()
    total_pages = math.ceil(total / page_size) if total > 0 else 1

    items = (
        query.order_by(Offer.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    # Pre-fetch active blacklist identifiers once to prevent N+1 queries in loop
    active_entries = db.query(BlacklistEntry.identifier).filter(
        BlacklistEntry.is_active.is_(True),
        BlacklistEntry.status == "active",
    ).all()
    active_idents = [e[0].lower() for e in active_entries]

    responses = []
    for item in items:
        resp = OfferResponse.model_validate(item)
        resp.blacklisted = is_offer_entity_blacklisted(db, item, active_idents=active_idents)
        responses.append(resp)

    return OfferListResponse(
        items=responses,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def get_candidate_offer_detail(
    db: Session,
    offer_id: int,
    candidate: User,
) -> OfferDetailResponse:
    """
    Retrieve candidate offer details with decrypted extraction payload and fraud analysis.
    Returns 404 for non-existent or other candidate's offers to prevent enumeration (no 403).
    """
    offer = db.query(Offer).filter(
        Offer.id == offer_id,
        Offer.candidate_id == candidate.id,
    ).first()

    if not offer:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Offer not found.",
        )

    # Decrypt extracted metadata for owner
    extracted_data = None
    if offer.extracted_json_encrypted:
        try:
            decrypted_str = decrypt_data(offer.extracted_json_encrypted)
            extracted_data = ExtractedOfferData.model_validate(json.loads(decrypted_str))
        except Exception as exc:
            _warn_decrypt_failure(offer.id, exc)
            extracted_data = None

    analysis_dict = None
    if offer.analysis_json:
        try:
            analysis_dict = json.loads(offer.analysis_json)
        except Exception:
            analysis_dict = None

    response = OfferDetailResponse.model_validate(offer)
    response.extracted_data = extracted_data
    response.has_encrypted_compensation = bool(offer.encrypted_compensation)
    response.analysis = analysis_dict
    response.blacklisted = is_offer_entity_blacklisted(db, offer, extracted_data)
    return response
