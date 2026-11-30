from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class VerifyOfferRequest(BaseModel):
    decision: Literal["confirm", "reject"]
    note: str | None = Field(default=None, max_length=500)


class VerificationResponse(BaseModel):
    id: int
    offer_id: int
    verified_by_user_id: int | None = None
    company_id: int | None = None
    decision: str | None = None
    status: str
    notes: str | None = None
    verified_at: datetime | None = None
    hmac_stamp: str | None = None
    stamp_valid: bool = False
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class HRQueueOfferItem(BaseModel):
    id: int
    candidate_id: int
    company_name: str
    job_title: str
    status: str
    file_name: str
    file_size_bytes: int
    file_sha256: str
    trust_score: float | None = None
    verdict: str | None = None
    signals: list | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class HRQueueResponse(BaseModel):
    items: list[HRQueueOfferItem]
    total: int
    page: int
    page_size: int
    total_pages: int
