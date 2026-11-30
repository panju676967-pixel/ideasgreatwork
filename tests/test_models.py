from datetime import UTC, datetime, timedelta

from app.core.constants import (
    AuditAction,
    BlacklistType,
    ConsentStatus,
    FraudReportStatus,
    OfferStatus,
    UserRole,
    VerificationStatus,
)
from app.core.security import decrypt_data, encrypt_data, hash_password, verify_password
from app.models.models import (
    AuditLog,
    BlacklistEntry,
    Company,
    ConsentGrant,
    FraudReport,
    Offer,
    User,
    Verification,
)


def test_password_hashing_and_verification():
    plain = "SuperSecurePassword123!"
    hashed = hash_password(plain)
    assert hashed != plain
    assert verify_password(plain, hashed) is True
    assert verify_password("WrongPassword!", hashed) is False


def test_fernet_compensation_encryption():
    compensation_text = "Base: $150,000, Bonus: 15%, Equity: 2000 RSU"
    encrypted = encrypt_data(compensation_text)
    assert encrypted != compensation_text
    decrypted = decrypt_data(encrypted)
    assert decrypted == compensation_text


def test_models_persistence(db_session):
    # 1. Company
    company = Company(
        name="Test Corp",
        domain="testcorp.com",
        is_verified=True,
    )
    db_session.add(company)
    db_session.flush()
    assert company.id is not None

    # 2. Users (Admin, Candidate, HR)
    admin_user = User(
        email="admin@test.com",
        full_name="Admin User",
        hashed_password=hash_password("adminpass"),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    candidate_user = User(
        email="candidate@test.com",
        full_name="Candidate User",
        hashed_password=hash_password("candidatepass"),
        role=UserRole.CANDIDATE.value,
        is_active=True,
    )
    hr_user = User(
        email="hr@testcorp.com",
        full_name="HR User",
        hashed_password=hash_password("hrpass"),
        role=UserRole.HR.value,
        company_id=company.id,
        is_active=True,
    )
    db_session.add_all([admin_user, candidate_user, hr_user])
    db_session.flush()

    # 3. Offer with encrypted compensation
    offer = Offer(
        candidate_id=candidate_user.id,
        company_id=company.id,
        company_name="Test Corp",
        job_title="Software Architect",
        file_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        simhash="1010101010101010",
        file_name="offer.pdf",
        file_path="/uploads/test.pdf",
        mime_type="application/pdf",
        file_size_bytes=1024,
        status=OfferStatus.PENDING.value,
        encrypted_compensation=encrypt_data("$160,000 / year"),
    )
    db_session.add(offer)
    db_session.flush()
    assert offer.id is not None

    # 4. Verification
    verification = Verification(
        offer_id=offer.id,
        verified_by_user_id=hr_user.id,
        company_id=company.id,
        status=VerificationStatus.AUTHENTIC.value,
        confidence_score=0.98,
        findings="Offer confirmed against HR issuance records.",
    )
    db_session.add(verification)
    db_session.flush()
    assert verification.id is not None

    # 5. ConsentGrant
    grant = ConsentGrant(
        candidate_id=candidate_user.id,
        grantee_email="hr@testcorp.com",
        allowed_fields_json='["role", "ctc"]',
        grantee_user_id=hr_user.id,
        grantee_company_id=company.id,
        offer_id=offer.id,
        status=ConsentStatus.GRANTED.value,
        allow_compensation_view=True,
        expires_at=datetime.now(UTC) + timedelta(days=14),
    )
    db_session.add(grant)
    db_session.flush()
    assert grant.id is not None

    # 6. FraudReport
    fraud_report = FraudReport(
        reporter_id=candidate_user.id,
        offer_id=offer.id,
        target_type="company",
        target_id=company.id,
        target_company_name="Scam Agency",
        target_email="fake@scamagency.com",
        reason="Impersonating HR representative",
        description="Asked for advance payment for laptop equipment.",
        status=FraudReportStatus.SUBMITTED.value,
    )
    db_session.add(fraud_report)
    db_session.flush()
    assert fraud_report.id is not None

    # 7. BlacklistEntry
    blacklist = BlacklistEntry(
        entity_type=BlacklistType.EMAIL.value,
        identifier="fake@scamagency.com",
        reason="Advance fee recruitment scam",
        evidence_summary="Extracted from candidate fraud complaint with wire instructions.",
        source_fraud_report_id=fraud_report.id,
        added_by_id=admin_user.id,
        is_active=True,
    )
    db_session.add(blacklist)
    db_session.flush()
    assert blacklist.id is not None

    # 8. AuditLog
    audit = AuditLog(
        actor_id=admin_user.id,
        action=AuditAction.BLACKLIST_ADDED.value,
        resource_type="blacklist_entry",
        resource_id=str(blacklist.id),
        payload_json='{"action": "add_to_blacklist"}',
    )
    db_session.add(audit)
    db_session.commit()
    assert audit.id is not None


def test_jwt_token_lifecycle():
    from app.core.security import create_access_token, decode_access_token
    token = create_access_token({"sub": "user@test.com", "role": "candidate"})
    assert isinstance(token, str)
    decoded = decode_access_token(token)
    assert decoded is not None
    assert decoded["sub"] == "user@test.com"
    assert decoded["role"] == "candidate"


def test_audit_log_recording(db_session):
    from app.core.audit import record_audit_log
    from app.core.constants import AuditAction
    log = record_audit_log(
        db=db_session,
        action=AuditAction.USER_LOGIN.value,
        resource_type="auth",
        resource_id="1",
        payload={"method": "password"},
    )
    assert log.id is not None
    assert log.action == "user_login"
    assert "password" in log.payload_json
