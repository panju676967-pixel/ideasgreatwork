import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.core.database import Base


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


class User(Base):
    """User account supporting candidate, HR, company_admin, and admin roles."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    hashed_password = Column(String(255), nullable=False)
    full_name = Column(String(255), nullable=False)
    role = Column(String(50), nullable=False, index=True)  # candidate, hr, company_admin, admin
    is_active = Column(Boolean, default=True, nullable=False)
    company_id = Column(Integer, ForeignKey("companies.id", ondelete="SET NULL"), nullable=True, index=True)

    # Brute-force protection & account lockout
    failed_login_attempts = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    # Relationships
    company = relationship("Company", back_populates="members")
    offers = relationship("Offer", back_populates="candidate", foreign_keys="Offer.candidate_id")
    verifications_performed = relationship("Verification", back_populates="verifier", foreign_keys="Verification.verified_by_user_id")
    consent_grants_given = relationship("ConsentGrant", back_populates="candidate", foreign_keys="ConsentGrant.candidate_id")
    consent_grants_received = relationship("ConsentGrant", back_populates="grantee_user", foreign_keys="ConsentGrant.grantee_user_id")
    fraud_reports_submitted = relationship("FraudReport", back_populates="reporter", foreign_keys="FraudReport.reporter_id")
    audit_logs = relationship("AuditLog", back_populates="actor")


class Company(Base):
    """Hiring organization registered on OFFERtrust."""
    __tablename__ = "companies"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False, index=True)
    domain = Column(String(255), unique=True, nullable=True, index=True)
    is_verified = Column(Boolean, default=False, nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    # Relationships
    members = relationship("User", back_populates="company")
    offers = relationship("Offer", back_populates="company")
    verifications = relationship("Verification", back_populates="company")
    consent_grants = relationship("ConsentGrant", back_populates="grantee_company")


class Offer(Base):
    """Recruitment offer letter record with cryptographic and perceptual hashes."""
    __tablename__ = "offers"

    id = Column(Integer, primary_key=True, index=True)
    candidate_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    company_id = Column(Integer, ForeignKey("companies.id", ondelete="SET NULL"), nullable=True, index=True)
    company_name = Column(String(255), nullable=False, index=True)
    job_title = Column(String(255), nullable=False, index=True)
    department = Column(String(255), nullable=True)
    location = Column(String(255), nullable=True)

    offer_date = Column(DateTime(timezone=True), nullable=True)
    joining_date = Column(DateTime(timezone=True), nullable=True)
    status = Column(String(50), nullable=False, default="pending", index=True)

    # Duplicate & Fraud Prevention Hashes & SimHash Bands (Indexed lookup)
    file_sha256 = Column(String(64), nullable=False, index=True)
    simhash = Column(String(64), nullable=True, index=True)
    simhash_band_0 = Column(String(4), nullable=True, index=True)
    simhash_band_1 = Column(String(4), nullable=True, index=True)
    simhash_band_2 = Column(String(4), nullable=True, index=True)
    simhash_band_3 = Column(String(4), nullable=True, index=True)

    # Trust Score & Fraud Analysis
    trust_score = Column(Float, nullable=True)
    verdict = Column(String(50), nullable=True, index=True)  # "Likely Genuine", "Needs Review", "Likely Fake"
    analysis_json = Column(Text, nullable=True)

    # File storage metadata
    file_name = Column(String(255), nullable=False)
    file_path = Column(String(512), nullable=False)
    mime_type = Column(String(100), nullable=False)
    file_size_bytes = Column(Integer, nullable=False)

    # Extracted data
    raw_extracted_text = Column(Text, nullable=True)
    extracted_data_json = Column(Text, nullable=True)

    # Fernet encrypted payload & compensation
    encrypted_compensation = Column(Text, nullable=True)
    extracted_json_encrypted = Column(Text, nullable=True)
    extraction_method = Column(String(50), nullable=True)  # "gemini" or "rules"
    extraction_confidence = Column(Float, nullable=True, default=0.0)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    # Relationships
    candidate = relationship("User", back_populates="offers", foreign_keys=[candidate_id])
    company = relationship("Company", back_populates="offers")
    verifications = relationship("Verification", back_populates="offer", foreign_keys="Verification.offer_id")
    consent_grants = relationship("ConsentGrant", back_populates="offer")

    __table_args__ = (
        Index("idx_offers_candidate_status", "candidate_id", "status"),
        Index("idx_offers_candidate_created", "candidate_id", "created_at"),
        Index("idx_offers_company_status", "company_id", "status"),
        Index("idx_offers_sha256", "file_sha256"),
        Index("idx_offers_simhash", "simhash"),
        Index("idx_offers_simhash_bands", "simhash_band_0", "simhash_band_1", "simhash_band_2", "simhash_band_3"),
    )


class Verification(Base):
    """Offer authenticity verification performed automatically or by HR."""
    __tablename__ = "verifications"

    id = Column(Integer, primary_key=True, index=True)
    offer_id = Column(Integer, ForeignKey("offers.id", ondelete="CASCADE"), nullable=False, index=True)
    verified_by_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    company_id = Column(Integer, ForeignKey("companies.id", ondelete="SET NULL"), nullable=True, index=True)

    status = Column(String(50), nullable=False, default="in_progress", index=True)
    confidence_score = Column(Float, default=0.0, nullable=False)
    exact_hash_match = Column(Boolean, default=False, nullable=False)
    simhash_similarity = Column(Float, nullable=True)
    duplicate_offer_id = Column(Integer, ForeignKey("offers.id", ondelete="SET NULL"), nullable=True, index=True)

    findings = Column(Text, nullable=True)
    notes = Column(Text, nullable=True)
    decision = Column(String(50), nullable=True)  # confirm | reject
    hmac_stamp = Column(String(64), nullable=True)
    timestamp_iso = Column(String(50), nullable=True)
    verified_at = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    # Relationships
    offer = relationship("Offer", back_populates="verifications", foreign_keys=[offer_id])
    verifier = relationship("User", back_populates="verifications_performed", foreign_keys=[verified_by_user_id])
    company = relationship("Company", back_populates="verifications")
    duplicate_offer = relationship("Offer", foreign_keys=[duplicate_offer_id])


class ConsentGrant(Base):
    """Consent given by a candidate to share offer and compensation details."""
    __tablename__ = "consent_grants"

    id = Column(Integer, primary_key=True, index=True)
    candidate_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    grantee_email = Column(String(255), nullable=False, index=True)
    allowed_fields_json = Column(Text, nullable=False)
    grantee_user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    grantee_company_id = Column(Integer, ForeignKey("companies.id", ondelete="CASCADE"), nullable=True, index=True)
    offer_id = Column(Integer, ForeignKey("offers.id", ondelete="CASCADE"), nullable=True, index=True)

    status = Column(String(50), nullable=False, default="pending", index=True)
    allow_compensation_view = Column(Boolean, default=True, nullable=False)
    purpose = Column(String(255), nullable=True, default="Compensation & employment verification")
    one_time = Column(Boolean, default=False, nullable=False)

    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    # Relationships
    candidate = relationship("User", back_populates="consent_grants_given", foreign_keys=[candidate_id])
    grantee_user = relationship("User", back_populates="consent_grants_received", foreign_keys=[grantee_user_id])
    grantee_company = relationship("Company", back_populates="consent_grants")
    offer = relationship("Offer", back_populates="consent_grants")

    __table_args__ = (
        Index("idx_consent_candidate_grantee", "candidate_id", "grantee_company_id", "status"),
        Index("idx_consent_grantee_active", "grantee_email", "status", "expires_at"),
        Index("idx_consent_offer_grantee_revoked", "offer_id", "grantee_email", "revoked_at"),
    )


class FraudReport(Base):
    """Reports of fraudulent offers, fake recruitment agencies, or scam contacts."""
    __tablename__ = "fraud_reports"

    id = Column(Integer, primary_key=True, index=True)
    reporter_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    offer_id = Column(Integer, ForeignKey("offers.id", ondelete="SET NULL"), nullable=True, index=True)

    target_type = Column(String(50), nullable=False, default="offer", index=True)  # offer | company
    target_id = Column(Integer, nullable=False, index=True)
    target_company_name = Column(String(255), nullable=True, index=True)
    target_recruiter_name = Column(String(255), nullable=True)
    target_email = Column(String(255), nullable=True, index=True)
    target_phone = Column(String(100), nullable=True)

    reason = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)
    evidence_file_path = Column(String(512), nullable=True)
    evidence_file_sha256 = Column(String(64), nullable=True)

    status = Column(String(50), nullable=False, default="submitted", index=True)  # submitted, accepted, rejected, dismissed
    admin_notes = Column(Text, nullable=True)
    reviewed_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    # Relationships
    reporter = relationship("User", back_populates="fraud_reports_submitted", foreign_keys=[reporter_id])
    offer = relationship("Offer")
    reviewer = relationship("User", foreign_keys=[reviewed_by_id])

    __table_args__ = (
        Index("idx_reports_reporter_target", "reporter_id", "target_type", "target_id", "status"),
        Index("idx_reports_target_status", "target_type", "target_id", "status"),
    )


class BlacklistEntry(Base):
    """Evidence-backed registry of fraudulent recruiters, forged domains, or bad entities."""
    __tablename__ = "blacklist_entries"

    id = Column(Integer, primary_key=True, index=True)
    entity_type = Column(String(50), nullable=False, index=True)  # organization, recruiter, domain, email, phone
    identifier = Column(String(255), nullable=False, index=True)  # e.g. fake-hr@scam-google.com
    reason = Column(String(255), nullable=False)
    evidence_summary = Column(Text, nullable=False)

    status = Column(String(50), nullable=False, default="active", index=True)  # active, under_appeal, removed
    appeal_notes = Column(Text, nullable=True)
    evidence_report_ids_json = Column(Text, nullable=True)
    evidence_count = Column(Integer, default=1, nullable=False)

    source_fraud_report_id = Column(Integer, ForeignKey("fraud_reports.id", ondelete="SET NULL"), nullable=True)
    added_by_id = Column(Integer, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True)
    is_active = Column(Boolean, default=True, nullable=False, index=True)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)
    updated_at = Column(DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False)

    # Relationships
    source_fraud_report = relationship("FraudReport")
    added_by = relationship("User", foreign_keys=[added_by_id])

    __table_args__ = (
        Index("idx_blacklist_type_identifier", "entity_type", "identifier"),
        Index("idx_blacklist_active_status", "is_active", "status"),
    )


class AuditLog(Base):
    """Append-only audit trail for compliance, security, and verification history."""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    actor_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    action = Column(String(100), nullable=False, index=True)
    resource_type = Column(String(100), nullable=False, index=True)
    resource_id = Column(String(100), nullable=True, index=True)

    ip_address = Column(String(45), nullable=True)
    user_agent = Column(String(512), nullable=True)
    payload_json = Column(Text, nullable=True)
    prev_hash = Column(String(64), nullable=True)
    entry_hash = Column(String(64), nullable=True, index=True)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False, index=True)

    # Relationships
    actor = relationship("User", back_populates="audit_logs")

    __table_args__ = (
        Index("idx_audit_action_resource", "action", "resource_type", "resource_id"),
        Index("idx_audit_resource_created", "resource_type", "created_at"),
        Index("idx_audit_target_created", "resource_type", "resource_id", "created_at"),
    )


class RevokedToken(Base):
    """Server-side denylist of logged-out JWT IDs (jti) until their natural expiry."""

    __tablename__ = "revoked_tokens"

    id = Column(Integer, primary_key=True, index=True)
    jti = Column(String(64), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    revoked_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
