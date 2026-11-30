
from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    Query,
    Request,
    UploadFile,
    status,
)
from sqlalchemy.orm import Session

from app.core.audit import verify_audit_log_chain
from app.core.constants import UserRole
from app.core.database import get_db
from app.core.deps import get_current_user, require_role
from app.models.models import User
from app.schemas.report_blacklist import (
    AdminBlacklistResponse,
    AppealBlacklistRequest,
    CreateBlacklistRequest,
    PublicBlacklistResponse,
    ReportListResponse,
    ReportResponse,
    ResolveBlacklistRequest,
    ReviewReportRequest,
)
from app.schemas.user import MessageResponse
from app.services.report_blacklist_service import (
    appeal_blacklist,
    create_blacklist_entry,
    list_admin_reports,
    list_public_blacklist,
    resolve_blacklist,
    review_fraud_report,
    submit_fraud_report,
)

router = APIRouter(tags=["Fraud Reports & Blacklist"])


@router.post(
    "/api/reports",
    response_model=ReportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Submit a fraud or scam report with optional evidence",
)
async def submit_report_endpoint(
    request: Request,
    target_type: str = Form(...),
    target_id: int = Form(...),
    description: str = Form(...),
    reason: str | None = Form(None),
    evidence_file: UploadFile | None = File(None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportResponse:
    report = await submit_fraud_report(
        db=db,
        target_type=target_type,
        target_id=target_id,
        description=description,
        evidence_file=evidence_file,
        current_user=current_user,
        request=request,
        reason=reason,
    )
    return ReportResponse.model_validate(report)


@router.get(
    "/api/admin/reports",
    response_model=ReportListResponse,
    status_code=status.HTTP_200_OK,
    summary="List all fraud reports (Admin only)",
)
def list_reports_admin_endpoint(
    status_filter: str | None = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=50),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.ADMIN)),
) -> ReportListResponse:
    return list_admin_reports(
        db=db,
        status_filter=status_filter,
        page=page,
        page_size=page_size,
    )


@router.post(
    "/api/admin/reports/{report_id}/review",
    response_model=ReportResponse,
    status_code=status.HTTP_200_OK,
    summary="Review fraud report (Admin only)",
)
def review_report_endpoint(
    report_id: int,
    req: ReviewReportRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.ADMIN)),
) -> ReportResponse:
    report = review_fraud_report(
        db=db,
        report_id=report_id,
        decision=req.decision,
        note=req.note,
        current_user=current_user,
        request=request,
    )
    return ReportResponse.model_validate(report)


@router.post(
    "/api/admin/blacklist",
    response_model=AdminBlacklistResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create evidence-backed blacklist entry (Admin only)",
)
def create_blacklist_endpoint(
    req: CreateBlacklistRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.ADMIN)),
) -> AdminBlacklistResponse:
    entry = create_blacklist_entry(
        db=db,
        req=req,
        current_user=current_user,
        request=request,
    )
    import json
    return AdminBlacklistResponse(
        id=entry.id,
        entity_type=entry.entity_type,
        identifier=entry.identifier,
        reason=entry.reason,
        status=entry.status,
        evidence_count=entry.evidence_count,
        evidence_report_ids=json.loads(entry.evidence_report_ids_json or "[]"),
        appeal_notes=entry.appeal_notes,
        is_active=entry.is_active,
        created_at=entry.created_at,
        updated_at=entry.updated_at,
    )


@router.post(
    "/api/blacklist/{blacklist_id}/appeal",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Submit appeal against a blacklist entry (Any authenticated user)",
)
def appeal_blacklist_endpoint(
    blacklist_id: int,
    req: AppealBlacklistRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> MessageResponse:
    appeal_blacklist(
        db=db,
        blacklist_id=blacklist_id,
        appeal_note=req.appeal_note,
        current_user=current_user,
        request=request,
    )
    return MessageResponse(message="Appeal submitted successfully. Status updated to under_appeal.")


@router.post(
    "/api/admin/blacklist/{blacklist_id}/resolve",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Resolve blacklist entry (Admin only: uphold or remove)",
)
def resolve_blacklist_endpoint(
    blacklist_id: int,
    req: ResolveBlacklistRequest,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.ADMIN)),
) -> MessageResponse:
    entry = resolve_blacklist(
        db=db,
        blacklist_id=blacklist_id,
        resolution=req.resolution,
        note=req.note,
        current_user=current_user,
        request=request,
    )
    return MessageResponse(message=f"Blacklist entry resolved to '{entry.status}'.")


@router.get(
    "/api/blacklist",
    response_model=PublicBlacklistResponse,
    status_code=status.HTTP_200_OK,
    summary="Public registry of active blacklist entries (No auth required)",
)
@router.get(
    "/api/blacklist/public",
    response_model=PublicBlacklistResponse,
    status_code=status.HTTP_200_OK,
    include_in_schema=False,
)
def get_public_blacklist_endpoint(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=50),
    db: Session = Depends(get_db),
) -> PublicBlacklistResponse:
    return list_public_blacklist(
        db=db,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/api/admin/audit/verify",
    status_code=status.HTTP_200_OK,
    summary="Verify tamper-evident SHA-256 audit log chain integrity (Admin only)",
)
def verify_audit_chain_endpoint(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_role(UserRole.ADMIN)),
) -> dict[str, bool | int]:
    is_valid, count_or_id = verify_audit_log_chain(db)
    return {
        "valid": is_valid,
        "verified_entries": count_or_id if is_valid else 0,
        "failing_entry_id": 0 if is_valid else count_or_id,
    }
