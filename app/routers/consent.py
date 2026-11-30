from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.core.constants import UserRole
from app.core.database import get_db
from app.core.deps import get_current_user, require_role
from app.models.models import User
from app.schemas.consent import (
    ConsentGrantResponse,
    CreateConsentRequest,
    OfferConsentsResponse,
    SharedOfferListResponse,
    SharedOfferResponse,
)
from app.schemas.user import MessageResponse
from app.services.consent_service import (
    create_consent,
    get_offer_consents,
    get_shared_offer_fields,
    list_offers_shared_with_me,
    revoke_consent,
)

router = APIRouter(tags=["Consent & Sharing"])


@router.post(
    "/api/offers/{offer_id}/consents",
    response_model=ConsentGrantResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create consent grant to share verified offer details (Owner Candidate only)",
)
def create_offer_consent_endpoint(
    offer_id: int,
    req: CreateConsentRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.CANDIDATE)),
) -> ConsentGrantResponse:
    return create_consent(
        db=db,
        offer_id=offer_id,
        req=req,
        current_user=current_user,
        request=request,
    )


@router.delete(
    "/api/consents/{consent_id}",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke consent grant (Owner Candidate only)",
)
def revoke_consent_endpoint(
    consent_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.CANDIDATE)),
) -> MessageResponse:
    revoke_consent(
        db=db,
        consent_id=consent_id,
        current_user=current_user,
        request=request,
    )
    return MessageResponse(message="Consent grant successfully revoked.")


@router.get(
    "/api/offers/{offer_id}/consents",
    response_model=OfferConsentsResponse,
    status_code=status.HTTP_200_OK,
    summary="List grants and access history for an offer (Owner Candidate only)",
)
def get_offer_consents_endpoint(
    offer_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.CANDIDATE)),
) -> OfferConsentsResponse:
    return get_offer_consents(
        db=db,
        offer_id=offer_id,
        current_user=current_user,
    )


@router.get(
    "/api/shared/{offer_id}",
    response_model=SharedOfferResponse,
    status_code=status.HTTP_200_OK,
    summary="Access consented offer fields (Grantee only, active grant required)",
)
def get_shared_offer_endpoint(
    offer_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> SharedOfferResponse:
    return get_shared_offer_fields(
        db=db,
        offer_id=offer_id,
        current_user=current_user,
        request=request,
    )


@router.get(
    "/api/shared",
    response_model=SharedOfferListResponse,
    status_code=status.HTTP_200_OK,
    summary="List offers actively shared with the authenticated user",
)
def list_shared_offers_endpoint(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=50),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> SharedOfferListResponse:
    return list_offers_shared_with_me(
        db=db,
        current_user=current_user,
        page=page,
        page_size=page_size,
    )
