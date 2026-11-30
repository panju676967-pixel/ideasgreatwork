from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, field_validator

VALID_CONSENT_FIELDS = {
    "role",
    "ctc",
    "base_salary",
    "variable_pay",
    "joining_date",
    "location",
    "company_name",
}


class CreateConsentRequest(BaseModel):
    grantee_email: EmailStr
    allowed_fields: list[str]
    expires_at: datetime

    @field_validator("allowed_fields")
    @classmethod
    def validate_allowed_fields(cls, fields: list[str]) -> list[str]:
        if not fields:
            raise ValueError("allowed_fields list cannot be empty.")
        invalid = [f for f in fields if f not in VALID_CONSENT_FIELDS]
        if invalid:
            raise ValueError(f"Invalid fields specified: {invalid}. Must be subset of {sorted(VALID_CONSENT_FIELDS)}.")
        return sorted(list(set(fields)))

    @field_validator("expires_at")
    @classmethod
    def validate_expiry(cls, exp: datetime) -> datetime:
        now = datetime.now(UTC)
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=UTC)
        if exp <= now:
            raise ValueError("expires_at must be in the future.")
        if exp > now + timedelta(days=90):
            raise ValueError("expires_at cannot exceed 90 days from current date.")
        return exp


class ConsentGrantResponse(BaseModel):
    id: int
    offer_id: int
    candidate_id: int
    grantee_email: str
    allowed_fields: list[str]
    status: str
    expires_at: datetime
    revoked_at: datetime | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AccessHistoryItem(BaseModel):
    viewed_by_email: str
    viewed_at: datetime
    fields_accessed: list[str]


class OfferConsentsResponse(BaseModel):
    offer_id: int
    grants: list[ConsentGrantResponse]
    access_history: list[AccessHistoryItem]


class SharedOfferResponse(BaseModel):
    offer_id: int
    fields: dict[str, Any]


class SharedOfferListItem(BaseModel):
    offer_id: int
    grant_id: int
    allowed_fields: list[str]
    expires_at: datetime


class SharedOfferListResponse(BaseModel):
    items: list[SharedOfferListItem]
    total: int
    page: int
    page_size: int
    total_pages: int
