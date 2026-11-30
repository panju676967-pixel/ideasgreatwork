from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.core.constants import UserRole
from app.core.database import get_db
from app.core.deps import get_current_user, require_role
from app.core.limiter import upload_rate_limiter, verify_rate_limiter
from app.models.models import User
from app.schemas.offer import OfferResponse
from app.schemas.verification import (
    HRQueueResponse,
    VerificationResponse,
    VerifyOfferRequest,
)
from app.services.offer_service import save_uploaded_file_stream
from app.services.verification_service import (
    get_company_hr_queue,
    get_verification_record,
    issue_offer_by_hr,
    verify_offer_by_hr,
)

router = APIRouter(tags=["HR Verification"])


@router.post(
    "/api/offers/{offer_id}/verify",
    response_model=VerificationResponse,
    status_code=status.HTTP_200_OK,
    summary="Verify recruitment offer authenticity (HR/Company Admin of same company)",
)
def verify_offer_endpoint(
    offer_id: int,
    req: VerifyOfferRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> VerificationResponse:
    verify_rate_limiter.check(request)
    verif = verify_offer_by_hr(
        db=db,
        offer_id=offer_id,
        decision=req.decision,
        note=req.note,
        current_user=current_user,
        request=request,
    )
    # New verification has valid stamp
    res = VerificationResponse.model_validate(verif)
    res.stamp_valid = True
    return res


@router.get(
    "/api/offers/{offer_id}/verification",
    response_model=VerificationResponse,
    status_code=status.HTTP_200_OK,
    summary="Get offer verification record with dynamic HMAC stamp check",
)
def get_offer_verification_endpoint(
    offer_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> VerificationResponse:
    return get_verification_record(
        db=db,
        offer_id=offer_id,
        current_user=current_user,
    )


@router.get(
    "/api/hr/queue",
    response_model=HRQueueResponse,
    status_code=status.HTTP_200_OK,
    summary="Get pending verification queue for HR's company",
)
def get_hr_queue_endpoint(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=50),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> HRQueueResponse:
    return get_company_hr_queue(
        db=db,
        current_user=current_user,
        page=page,
        page_size=page_size,
    )


@router.post(
    "/api/hr/offers",
    response_model=OfferResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Issue an official pre-verified offer letter to a candidate (HR/Company Admin only)",
)
async def issue_offer_endpoint(
    request: Request,
    candidate_email: str = Form(...),
    note: str | None = Form(default=None),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.HR, UserRole.COMPANY_ADMIN)),
) -> OfferResponse:
    upload_rate_limiter.check(request)
    target_path, file_bytes, mime_type, file_size = await save_uploaded_file_stream(file)
    offer = issue_offer_by_hr(
        db=db,
        candidate_email=candidate_email,
        file_path=target_path,
        file_bytes=file_bytes,
        mime_type=mime_type,
        file_size_bytes=file_size,
        original_filename=file.filename or "official_offer",
        note=note,
        current_user=current_user,
        request=request,
    )
    return OfferResponse.model_validate(offer)
