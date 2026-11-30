from fastapi import (
    APIRouter,
    Depends,
    File,
    Query,
    Request,
    UploadFile,
    status,
)
from sqlalchemy.orm import Session

from app.core.constants import UserRole
from app.core.database import get_db
from app.core.deps import get_current_user, require_role
from app.core.limiter import analysis_rate_limiter, upload_rate_limiter
from app.models.models import User
from app.schemas.offer import (
    AnalyzeOfferResponse,
    OfferDetailResponse,
    OfferListResponse,
    OfferResponse,
)
from app.services.offer_service import (
    analyze_offer_by_id,
    create_offer_from_upload,
    get_candidate_offer_detail,
    list_candidate_offers,
    save_uploaded_file_stream,
)

router = APIRouter(prefix="/api/offers", tags=["Offers"])


@router.post(
    "",
    response_model=OfferResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload recruitment offer letter (Candidate only)",
)
async def upload_offer(
    request: Request,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.CANDIDATE)),
) -> OfferResponse:
    # 0. Rate limit upload attempts
    upload_rate_limiter.check(request)

    # 1. Stream file with 5 MB cap and validate magic bytes
    target_path, file_bytes, mime_type, file_size = await save_uploaded_file_stream(file)

    # 2. Extract text, extract metadata, encrypt compensation, and save Offer (auto-runs analysis)
    offer = create_offer_from_upload(
        db=db,
        file_path=target_path,
        file_bytes=file_bytes,
        mime_type=mime_type,
        file_size_bytes=file_size,
        original_filename=file.filename or "offer",
        candidate=current_user,
        request=request,
    )

    return OfferResponse.model_validate(offer)


@router.get(
    "",
    response_model=OfferListResponse,
    status_code=status.HTTP_200_OK,
    summary="List candidate offers (Paginated)",
)
def get_my_offers(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=50),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.CANDIDATE)),
) -> OfferListResponse:
    return list_candidate_offers(
        db=db,
        candidate=current_user,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{offer_id}",
    response_model=OfferDetailResponse,
    status_code=status.HTTP_200_OK,
    summary="Get offer details by ID (Owner only, 404 on mismatch)",
)
def get_offer_by_id(
    offer_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.CANDIDATE)),
) -> OfferDetailResponse:
    return get_candidate_offer_detail(
        db=db,
        offer_id=offer_id,
        candidate=current_user,
    )


@router.post(
    "/{offer_id}/analyze",
    response_model=AnalyzeOfferResponse,
    status_code=status.HTTP_200_OK,
    summary="Run or re-run fraud & fake detection analysis (Owner, matching HR, or Admin)",
)
def analyze_offer(
    offer_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AnalyzeOfferResponse:
    analysis_rate_limiter.check(request)
    offer, result = analyze_offer_by_id(
        db=db,
        offer_id=offer_id,
        current_user=current_user,
        request=request,
    )
    return AnalyzeOfferResponse(
        message="Offer analysis completed successfully",
        offer_id=offer.id,
        trust_score=result.trust_score,
        verdict=result.verdict,
        status=offer.status,
        analysis=result.to_dict(),
    )
