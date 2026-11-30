from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ReportResponse(BaseModel):
    id: int
    reporter_id: int | None = None
    target_type: str
    target_id: int
    reason: str
    description: str
    status: str
    evidence_file_path: str | None = None
    evidence_file_sha256: str | None = None
    admin_notes: str | None = None
    reviewed_by_id: int | None = None
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ReportListResponse(BaseModel):
    items: list[ReportResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class ReviewReportRequest(BaseModel):
    decision: Literal["accepted", "rejected"]
    note: str | None = Field(default=None, max_length=500)


class CreateBlacklistRequest(BaseModel):
    subject_type: str | None = None
    entity_type: str | None = None
    subject_identifier: str | None = None
    identifier: str | None = None
    reason: str = Field(..., min_length=3, max_length=255)
    evidence_summary: str | None = None
    evidence_report_ids: list[int] = Field(..., min_length=1)


class AppealBlacklistRequest(BaseModel):
    appeal_note: str = Field(..., min_length=10, max_length=1000)


class ResolveBlacklistRequest(BaseModel):
    resolution: Literal["uphold", "remove"]
    note: str | None = Field(default=None, max_length=500)


class PublicBlacklistEntryResponse(BaseModel):
    id: int
    entity_type: str
    identifier: str
    reason: str
    evidence_count: int
    added_at: datetime
    created_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class PublicBlacklistResponse(BaseModel):
    items: list[PublicBlacklistEntryResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class AdminBlacklistResponse(BaseModel):
    id: int
    entity_type: str
    identifier: str
    reason: str
    status: str
    evidence_count: int
    evidence_report_ids: list[int]
    appeal_notes: str | None = None
    is_active: bool
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)
