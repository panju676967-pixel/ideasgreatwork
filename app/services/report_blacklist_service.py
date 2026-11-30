import json
import math
import re
import time
import uuid
from collections import defaultdict
from pathlib import Path

from fastapi import HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.config import settings
from app.core.constants import MAX_PAGE_SIZE, AuditAction
from app.core.hashing import compute_sha256
from app.models.models import BlacklistEntry, FraudReport, User
from app.schemas.report_blacklist import (
    CreateBlacklistRequest,
    PublicBlacklistEntryResponse,
    PublicBlacklistResponse,
    ReportListResponse,
    ReportResponse,
)
from app.services.extraction import validate_file_magic_bytes
from app.services.offer_service import sanitize_filename


class ReportRateLimiter:
    """Sliding-window rate limiter: max 5 reports per hour per user."""

    def __init__(self, max_reports: int = 5, window_seconds: int = 3600):
        self.max_reports = max_reports
        self.window_seconds = window_seconds
        self._user_records: dict[int, list[float]] = defaultdict(list)

    def check(self, user_id: int) -> None:
        now = time.time()
        cutoff = now - self.window_seconds
        valid_ts = [ts for ts in self._user_records[user_id] if ts > cutoff]
        if len(valid_ts) >= self.max_reports:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Report submission rate limit exceeded (maximum 5 reports per hour).",
            )
        valid_ts.append(now)
        self._user_records[user_id] = valid_ts

    def reset(self) -> None:
        self._user_records.clear()


report_limiter = ReportRateLimiter()


async def process_optional_evidence_file(file: UploadFile | None) -> tuple[str | None, str | None]:
    """Stream, validate magic bytes, compute SHA-256 and persist evidence file."""
    if not file or not file.filename:
        return None, None

    upload_dir = Path(settings.UPLOAD_DIR)
    upload_dir.mkdir(parents=True, exist_ok=True)

    sanitized = sanitize_filename(file.filename)
    ext = Path(sanitized).suffix.lower()
    unique_filename = f"evidence_{uuid.uuid4().hex}{ext}"
    target_path = upload_dir / unique_filename

    total_bytes = 0
    all_chunks = bytearray()
    first_chunk = True

    chunk_size = 64 * 1024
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
                    detail="Evidence file exceeds maximum allowed size of 5 MB.",
                )
            if first_chunk:
                validate_file_magic_bytes(chunk[:512], sanitized)
                first_chunk = False
            all_chunks.extend(chunk)
            f_out.write(chunk)

    if total_bytes == 0:
        target_path.unlink(missing_ok=True)
        return None, None

    sha = compute_sha256(bytes(all_chunks))
    return str(target_path), sha


def mask_identifier(entity_type: str, identifier: str) -> str:
    """Mask email or phone number to preserve privacy while identifying fraudulent actors."""
    ident = identifier.strip()
    if entity_type == "email" or "@" in ident:
        parts = ident.split("@", 1)
        local, domain = parts[0], parts[1] if len(parts) > 1 else ""
        if len(local) <= 1:
            masked_local = "*"
        else:
            masked_local = local[0] + "***"
        return f"{masked_local}@{domain}" if domain else masked_local
    elif entity_type == "phone":
        digits = re.sub(r"[^\d+]", "", ident)
        if digits.startswith("+"):
            prefix = digits[:3]
            suffix = digits[-4:] if len(digits) >= 7 else digits[-2:]
        else:
            prefix = digits[:2]
            suffix = digits[-4:] if len(digits) >= 6 else digits[-2:]
        return f"{prefix}-***-***-{suffix}"
    return ident


async def submit_fraud_report(
    db: Session,
    target_type: str,
    target_id: int,
    description: str,
    evidence_file: UploadFile | None,
    current_user: User,
    request: Request,
    reason: str | None = None,
) -> FraudReport:
    """Submit a fraud report with deduplication and hourly rate limiting."""
    report_limiter.check(current_user.id)

    if len(description.strip()) < 20 or len(description.strip()) > 2000:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Report description must be between 20 and 2000 characters.",
        )

    # Deduplication: same reporter cannot file two open reports against the same target
    existing = db.query(FraudReport).filter(
        FraudReport.reporter_id == current_user.id,
        FraudReport.target_type == target_type,
        FraudReport.target_id == target_id,
        FraudReport.status.in_(["submitted", "under_review"]),
    ).first()

    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An open report against this target has already been submitted.",
        )

    evidence_path, evidence_sha = await process_optional_evidence_file(evidence_file)

    report = FraudReport(
        reporter_id=current_user.id,
        target_type=target_type,
        target_id=target_id,
        reason=(reason.strip() if reason and reason.strip() else f"Fraudulent {target_type} report"),
        description=description.strip(),
        evidence_file_path=evidence_path,
        evidence_file_sha256=evidence_sha,
        status="submitted",
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    record_audit_log(
        db=db,
        action=AuditAction.FRAUD_REPORTED.value,
        resource_type="fraud_report",
        resource_id=str(report.id),
        actor_id=current_user.id,
        payload={"target_type": target_type, "target_id": target_id, "has_evidence": bool(evidence_path)},
        request=request,
    )

    return report


def list_admin_reports(
    db: Session,
    status_filter: str | None = None,
    page: int = 1,
    page_size: int = 10,
) -> ReportListResponse:
    """List fraud reports for admin review with optional status filter."""
    page = max(1, page)
    page_size = min(max(1, page_size), MAX_PAGE_SIZE)

    query = db.query(FraudReport)
    if status_filter:
        query = query.filter(FraudReport.status == status_filter)

    total = query.count()
    total_pages = math.ceil(total / page_size) if total > 0 else 1

    reports = (
        query.order_by(FraudReport.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    return ReportListResponse(
        items=[ReportResponse.model_validate(r) for r in reports],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def review_fraud_report(
    db: Session,
    report_id: int,
    decision: str,
    note: str | None,
    current_user: User,
    request: Request,
) -> FraudReport:
    """Admin review of fraud report (accepted | rejected)."""
    report = db.query(FraudReport).filter(FraudReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    report.status = "accepted" if decision == "accepted" else "rejected"
    report.admin_notes = note
    report.reviewed_by_id = current_user.id
    db.commit()
    db.refresh(report)

    record_audit_log(
        db=db,
        action=AuditAction.REPORT_REVIEWED.value,
        resource_type="fraud_report",
        resource_id=str(report.id),
        actor_id=current_user.id,
        payload={"decision": decision, "status": report.status},
        request=request,
    )

    return report


def create_blacklist_entry(
    db: Session,
    req: CreateBlacklistRequest,
    current_user: User,
    request: Request,
) -> BlacklistEntry:
    """
    Admin creates evidence-backed blacklist entry.
    Requires at least one ACCEPTED report that HAS evidence.
    """
    reports = db.query(FraudReport).filter(
        FraudReport.id.in_(req.evidence_report_ids),
        FraudReport.status == "accepted",
        FraudReport.evidence_file_path.isnot(None),
    ).all()

    if not reports:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Blacklist creation requires at least one accepted report with verified evidence files.",
        )

    valid_ids = [r.id for r in reports]

    entity_type = (req.entity_type or req.subject_type or "organization").strip().lower()
    raw_identifier = (req.identifier or req.subject_identifier or "").strip()
    if not raw_identifier:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Entity identifier is required.",
        )
    evidence_summary = (req.evidence_summary or f"Backed by {len(valid_ids)} accepted evidence report(s).").strip()

    entry = BlacklistEntry(
        entity_type=entity_type,
        identifier=raw_identifier.lower(),
        reason=req.reason.strip(),
        evidence_summary=evidence_summary,
        status="active",
        is_active=True,
        added_by_id=current_user.id,
        source_fraud_report_id=valid_ids[0],
        evidence_report_ids_json=json.dumps(valid_ids),
        evidence_count=len(valid_ids),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)

    record_audit_log(
        db=db,
        action=AuditAction.BLACKLIST_ADDED.value,
        resource_type="blacklist",
        resource_id=str(entry.id),
        actor_id=current_user.id,
        payload={"identifier": entry.identifier, "evidence_reports": valid_ids},
        request=request,
    )

    return entry


def appeal_blacklist(
    db: Session,
    blacklist_id: int,
    appeal_note: str,
    current_user: User,
    request: Request,
) -> BlacklistEntry:
    """Submit appeal note for a blacklist entry."""
    entry = db.query(BlacklistEntry).filter(BlacklistEntry.id == blacklist_id).first()
    if not entry:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Blacklist entry not found.")

    entry.status = "under_appeal"
    entry.appeal_notes = appeal_note
    db.commit()
    db.refresh(entry)

    record_audit_log(
        db=db,
        action="blacklist_appeal",
        resource_type="blacklist",
        resource_id=str(entry.id),
        actor_id=current_user.id,
        payload={"note": appeal_note},
        request=request,
    )

    return entry


def resolve_blacklist(
    db: Session,
    blacklist_id: int,
    resolution: str,
    note: str | None,
    current_user: User,
    request: Request,
) -> BlacklistEntry:
    """Admin resolves blacklist entry (uphold or remove). Never hard-deleted."""
    entry = db.query(BlacklistEntry).filter(BlacklistEntry.id == blacklist_id).first()
    if not entry:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Blacklist entry not found.")

    if resolution == "uphold":
        entry.status = "active"
        entry.is_active = True
    else:
        entry.status = "removed"
        entry.is_active = False

    db.commit()
    db.refresh(entry)

    record_audit_log(
        db=db,
        action=AuditAction.BLACKLIST_RESOLVED.value,
        resource_type="blacklist",
        resource_id=str(entry.id),
        actor_id=current_user.id,
        payload={"resolution": resolution, "status": entry.status, "is_active": entry.is_active},
        request=request,
    )

    return entry


def list_public_blacklist(
    db: Session,
    page: int = 1,
    page_size: int = 10,
) -> PublicBlacklistResponse:
    """Public, sanitized view of ACTIVE blacklist entries only. Leaks zero reporter/evidence data."""
    page = max(1, page)
    page_size = min(max(1, page_size), MAX_PAGE_SIZE)

    query = db.query(BlacklistEntry).filter(
        BlacklistEntry.is_active.is_(True),
        BlacklistEntry.status == "active",
    )

    total = query.count()
    total_pages = math.ceil(total / page_size) if total > 0 else 1

    entries = (
        query.order_by(BlacklistEntry.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    items = [
        PublicBlacklistEntryResponse(
            id=e.id,
            entity_type=e.entity_type,
            identifier=mask_identifier(e.entity_type, e.identifier),
            reason=e.reason,
            evidence_count=e.evidence_count,
            added_at=e.created_at,
            created_at=e.created_at,
        )
        for e in entries
    ]

    return PublicBlacklistResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )
