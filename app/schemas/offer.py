from datetime import datetime

from pydantic import BaseModel, ConfigDict


class ExtractedOfferData(BaseModel):
    company_name: str | None = "Unknown Company"
    role: str | None = "Candidate / Offer Recipient"
    ctc: str | None = None
    base_salary: str | None = None
    variable_pay: str | None = None
    joining_date: str | None = None
    location: str | None = None
    hr_name: str | None = None
    hr_email: str | None = None
    offer_date: str | None = None

    model_config = ConfigDict(extra="ignore")


class OfferResponse(BaseModel):
    id: int
    candidate_id: int
    company_name: str
    job_title: str
    status: str
    file_name: str
    file_size_bytes: int
    mime_type: str
    file_sha256: str
    simhash: str | None = None
    trust_score: float | None = None
    verdict: str | None = None
    blacklisted: bool = False
    extraction_method: str | None = None
    extraction_confidence: float | None = None
    created_at: datetime
    updated_at: datetime

    # Note: compensation details are never returned in plaintext on basic list/read
    # unless authorized and decrypted
    model_config = ConfigDict(from_attributes=True)


class OfferDetailResponse(OfferResponse):
    extracted_data: ExtractedOfferData | None = None
    has_encrypted_compensation: bool = False
    analysis: dict | None = None


class AnalyzeOfferResponse(BaseModel):
    message: str = "Offer analysis completed successfully"
    offer_id: int
    trust_score: float
    verdict: str
    status: str
    analysis: dict


class OfferListResponse(BaseModel):
    items: list[OfferResponse]
    total: int
    page: int
    page_size: int
    total_pages: int
