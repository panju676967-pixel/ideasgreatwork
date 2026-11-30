"""
Idempotent database initialization and demo seed.
Safe to run on every application startup. Ensures demo users, companies,
and realistic sample data (verified offer, fake offer, HR pending offer,
active blacklist entry) exist for instant testing and review.
"""

import json
from datetime import UTC, datetime, timedelta

from cryptography.fernet import InvalidToken
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.constants import OfferStatus, UserRole
from app.core.database import Base, SessionLocal, engine
from app.core.hashing import compute_sha256, compute_simhash, get_simhash_bands
from app.core.security import decrypt_data, encrypt_data, hash_password
from app.models.models import (
    BlacklistEntry,
    Company,
    ConsentGrant,
    FraudReport,
    Offer,
    User,
    Verification,
)
from app.services.verification_service import compute_verification_stamp


def check_encryption_key_matches_database(db: Session | None = None) -> None:
    """
    Refuse to start if the existing database holds data encrypted with a different ENCRYPTION_KEY.

    Tables must already exist. Does nothing for an empty database or one without encrypted values.
    The error message never contains any key or encrypted value.
    """
    should_close = False
    if db is None:
        db = SessionLocal()
        should_close = True
    try:
        row = (
            db.query(Offer.encrypted_compensation, Offer.extracted_json_encrypted)
            .filter(or_(Offer.encrypted_compensation.isnot(None), Offer.extracted_json_encrypted.isnot(None)))
            .filter(or_(Offer.encrypted_compensation != "", Offer.extracted_json_encrypted != ""))
            .first()
        )
    finally:
        if should_close:
            db.close()
    if row is None:
        return
    sample = next((value for value in row if value), None)
    if sample is None:
        return
    try:
        decrypt_data(sample)
    except InvalidToken:
        raise RuntimeError(
            "FATAL: The existing database was encrypted with a different ENCRYPTION_KEY than the one "
            "currently configured, so its encrypted data cannot be read. Either restore the original "
            "ENCRYPTION_KEY, or (for a development database ONLY) delete offertrust.db and start again "
            "(all data in it will be lost)."
        ) from None


def init_db_and_seed(db: Session | None = None):
    """Create all tables and seed sample data idempotently."""
    should_close = False
    if db is None:
        Base.metadata.create_all(bind=engine)
        db = SessionLocal()
        should_close = True

    try:
        # Fast single existence check: skip entire seed if demo data already exists
        existing_admin = db.query(User.id).filter(User.email == "platform.admin@example.com").first()
        if existing_admin is not None:
            existing_offer = db.query(Offer.id).filter(Offer.file_name == "Acme_Principal_Architect_Offer.pdf").first()
            if existing_offer is not None:
                return

        # 1. Seed Demo Company
        acme = db.query(Company).filter(Company.domain == "acme.com").first()
        if not acme:
            acme = Company(
                name="Acme Technologies Inc.",
                domain="acme.com",
                is_verified=True,
            )
            db.add(acme)
            db.commit()
            db.refresh(acme)

        # 2. Seed Demo Users for all 4 roles
        demo_users = {
            UserRole.CANDIDATE.value: {
                "email": "candidate.user@example.com",
                "full_name": "Alex Mercer",
                "password": "U4GnIS5BDjE5S3c!",
                "company_id": None,
            },
            UserRole.HR.value: {
                "email": "hr@acme.com",
                "full_name": "Elena Rostova",
                "password": "KzEx!74oBoVgtqhd",
                "company_id": acme.id,
            },
            UserRole.COMPANY_ADMIN.value: {
                "email": "company_admin@acme.com",
                "full_name": "Marcus Vance",
                "password": "0r!fPcaA36KQZ8hG",
                "company_id": acme.id,
            },
            UserRole.ADMIN.value: {
                "email": "platform.admin@example.com",
                "full_name": "Sophia Chen",
                "password": "xHER6Y!W7P2JRkyG",
                "company_id": None,
            },
        }

        user_objects = {}
        for role, uinfo in demo_users.items():
            u = db.query(User).filter(User.email == uinfo["email"]).first()
            if not u:
                u = User(
                    email=uinfo["email"],
                    full_name=uinfo["full_name"],
                    hashed_password=hash_password(uinfo["password"]),
                    role=role,
                    company_id=uinfo["company_id"],
                    is_active=True,
                )
                db.add(u)
                db.commit()
                db.refresh(u)
            user_objects[role] = u

        candidate_user = user_objects[UserRole.CANDIDATE.value]
        hr_user = user_objects[UserRole.HR.value]
        admin_user = user_objects[UserRole.ADMIN.value]

        now = datetime.now(UTC)

        # 3. Sample Data Item 1: VERIFIED genuine offer with active consent grant
        verified_offer = db.query(Offer).filter(
            Offer.file_name == "Acme_Principal_Architect_Offer.pdf"
        ).first()

        if not verified_offer:
            raw_text = (
                "Acme Technologies Inc. Official Appointment Letter\n"
                "Role: Principal Platform Architect\n"
                "Annual CTC: INR 45,00,000\n"
                "Base Salary: INR 36,00,000\n"
                "Variable Pay: INR 9,00,000\n"
                "Joining Date: 2027-01-15\n"
                "Work Location: Bengaluru, India\n"
                "HR Email: hr@acme.com\n"
            )
            sha = compute_sha256(raw_text.encode())
            sim = compute_simhash(raw_text)
            b0, b1, b2, b3 = get_simhash_bands(sim)

            ext_data = {
                "company_name": "Acme Technologies Inc.",
                "role": "Principal Platform Architect",
                "ctc": "INR 45,00,000",
                "base_salary": "INR 36,00,000",
                "variable_pay": "INR 9,00,000",
                "joining_date": "2027-01-15",
                "location": "Bengaluru, India",
                "hr_email": "hr@acme.com",
            }
            comp_terms = {"ctc": "INR 45,00,000", "base_salary": "INR 36,00,000", "variable_pay": "INR 9,00,000"}

            analysis_sample = {
                "trust_score": 96.0,
                "verdict": "Likely Genuine",
                "signals": [
                    {"name": "domain_mismatch", "triggered": False, "severity": "high", "explanation": "Corporate recruiter domain verified."},
                    {"name": "payment_request", "triggered": False, "severity": "critical", "explanation": "No fee or deposit requests detected."},
                    {"name": "blacklisted_company", "triggered": False, "severity": "critical", "explanation": "Company is not in fraud registry."},
                ],
            }

            verified_offer = Offer(
                candidate_id=candidate_user.id,
                company_id=acme.id,
                company_name=acme.name,
                job_title="Principal Platform Architect",
                location="Bengaluru, India",
                status=OfferStatus.VERIFIED.value,
                trust_score=96.0,
                verdict="Likely Genuine",
                file_sha256=sha,
                simhash=sim,
                simhash_band_0=b0,
                simhash_band_1=b1,
                simhash_band_2=b2,
                simhash_band_3=b3,
                file_name="Acme_Principal_Architect_Offer.pdf",
                file_path="/uploads/sample_acme_architect.pdf",
                mime_type="application/pdf",
                file_size_bytes=1024,
                encrypted_compensation=encrypt_data(json.dumps(comp_terms)),
                extracted_json_encrypted=encrypt_data(json.dumps(ext_data)),
                extraction_method="rules",
                extraction_confidence=0.98,
                analysis_json=json.dumps(analysis_sample),
            )
            db.add(verified_offer)
            db.commit()
            db.refresh(verified_offer)

            # Add Verification record with HMAC stamp
            iso_ts = now.isoformat()
            stamp = compute_verification_stamp(
                file_sha256=verified_offer.file_sha256,
                hr_user_id=hr_user.id,
                decision="confirm",
                timestamp_str=iso_ts,
            )
            ver = Verification(
                offer_id=verified_offer.id,
                verified_by_user_id=hr_user.id,
                company_id=acme.id,
                decision="confirm",
                status="authentic",
                hmac_stamp=stamp,
                timestamp_iso=iso_ts,
                findings="Offer verified against Acme payroll and recruitment records.",
                confidence_score=1.0,
            )
            db.add(ver)

            # Add active ConsentGrant to demo HR user
            grant = ConsentGrant(
                candidate_id=candidate_user.id,
                grantee_email=hr_user.email,
                allowed_fields_json=json.dumps(["role", "company_name", "ctc", "joining_date"]),
                offer_id=verified_offer.id,
                status="granted",
                expires_at=now + timedelta(days=60),
            )
            db.add(grant)
            db.commit()

        # 4. Sample Data Item 2: Flagged "Likely Fake" offer with visible signals
        fake_offer = db.query(Offer).filter(
            Offer.file_name == "Apex_Global_Scam_Offer.txt"
        ).first()

        if not fake_offer:
            raw_fake = (
                "Apex Global Innovations Appointment Letter\n"
                "Role: Junior Cloud Associate\n"
                "Annual CTC: INR 28,00,000\n"
                "HR Contact: recruiter.apex@gmail.com\n"
                "Deposit: Please transfer refundable training deposit of INR 15,000 prior to joining.\n"
                "Urgency: You must accept within 24 hours.\n"
            )
            sha_fake = compute_sha256(raw_fake.encode())
            sim_fake = compute_simhash(raw_fake)
            b0, b1, b2, b3 = get_simhash_bands(sim_fake)

            fake_ext = {
                "company_name": "Apex Global Innovations",
                "role": "Junior Cloud Associate",
                "ctc": "INR 28,00,000",
                "hr_email": "recruiter.apex@gmail.com",
            }

            fake_analysis = {
                "trust_score": 25.0,
                "verdict": "Likely Fake",
                "signals": [
                    {
                        "name": "payment_request",
                        "triggered": True,
                        "severity": "critical",
                        "explanation": "Solicits upfront fee or deposit (INR 15,000 training deposit).",
                    },
                    {
                        "name": "free_mail_sender",
                        "triggered": True,
                        "severity": "high",
                        "explanation": "Official recruitment communication sent from free webmail provider (@gmail.com).",
                    },
                    {
                        "name": "urgency_pressure",
                        "triggered": True,
                        "severity": "medium",
                        "explanation": "Pressure tactics detected: 'must accept within 24 hours'.",
                    },
                    {
                        "name": "unrealistic_compensation",
                        "triggered": True,
                        "severity": "high",
                        "explanation": "Offered compensation exceeds industry salary band maximum for junior tier.",
                    },
                ],
            }

            fake_offer = Offer(
                candidate_id=candidate_user.id,
                company_name="Apex Global Innovations",
                job_title="Junior Cloud Associate",
                status=OfferStatus.FLAGGED.value,
                trust_score=25.0,
                verdict="Likely Fake",
                file_sha256=sha_fake,
                simhash=sim_fake,
                simhash_band_0=b0,
                simhash_band_1=b1,
                simhash_band_2=b2,
                simhash_band_3=b3,
                file_name="Apex_Global_Scam_Offer.txt",
                file_path="/uploads/sample_apex_scam.txt",
                mime_type="text/plain",
                file_size_bytes=512,
                encrypted_compensation=encrypt_data(json.dumps({"ctc": "INR 28,00,000"})),
                extracted_json_encrypted=encrypt_data(json.dumps(fake_ext)),
                extraction_method="rules",
                extraction_confidence=0.85,
                analysis_json=json.dumps(fake_analysis),
            )
            db.add(fake_offer)
            db.commit()

        # 5. Sample Data Item 3: Pending offer in HR queue
        pending_offer = db.query(Offer).filter(
            Offer.file_name == "Acme_Senior_Backend_Offer.pdf"
        ).first()

        if not pending_offer:
            raw_pending = (
                "Acme Technologies Inc. Candidate Offer\n"
                "Role: Senior Backend Engineer\n"
                "Annual CTC: INR 32,00,000\n"
                "HR Email: hr@acme.com\n"
                "Joining Date: 2027-02-01\n"
            )
            sha_p = compute_sha256(raw_pending.encode())
            sim_p = compute_simhash(raw_pending)
            b0, b1, b2, b3 = get_simhash_bands(sim_p)

            pending_ext = {
                "company_name": "Acme Technologies Inc.",
                "role": "Senior Backend Engineer",
                "ctc": "INR 32,00,000",
                "hr_email": "hr@acme.com",
            }
            pending_analysis = {
                "trust_score": 88.0,
                "verdict": "Likely Genuine",
                "signals": [
                    {"name": "domain_mismatch", "triggered": False, "severity": "high", "explanation": "Corporate recruiter domain verified."},
                    {"name": "payment_request", "triggered": False, "severity": "critical", "explanation": "No upfront fee requested."},
                ],
            }

            pending_offer = Offer(
                candidate_id=candidate_user.id,
                company_id=acme.id,
                company_name=acme.name,
                job_title="Senior Backend Engineer",
                status=OfferStatus.PENDING.value,
                trust_score=88.0,
                verdict="Likely Genuine",
                file_sha256=sha_p,
                simhash=sim_p,
                simhash_band_0=b0,
                simhash_band_1=b1,
                simhash_band_2=b2,
                simhash_band_3=b3,
                file_name="Acme_Senior_Backend_Offer.pdf",
                file_path="/uploads/sample_acme_backend.pdf",
                mime_type="application/pdf",
                file_size_bytes=768,
                encrypted_compensation=encrypt_data(json.dumps({"ctc": "INR 32,00,000"})),
                extracted_json_encrypted=encrypt_data(json.dumps(pending_ext)),
                extraction_method="rules",
                extraction_confidence=0.92,
                analysis_json=json.dumps(pending_analysis),
            )
            db.add(pending_offer)
            db.commit()

        # 6. Sample Data Item 4: ACTIVE evidence-backed blacklist entry on public blacklist
        bl_entry = db.query(BlacklistEntry).filter(
            BlacklistEntry.identifier == "scam-careers-recruitment.com"
        ).first()

        if not bl_entry:
            # Create supporting accepted fraud report with evidence
            report = db.query(FraudReport).filter(
                FraudReport.target_company_name == "Scam Careers Agency"
            ).first()

            if not report:
                report = FraudReport(
                    reporter_id=candidate_user.id,
                    target_type="company",
                    target_id=999,
                    target_company_name="Scam Careers Agency",
                    target_email="hiring@scam-careers-recruitment.com",
                    reason="Advance fee recruitment scam",
                    description="Candidate received forged offer letter soliciting mandatory INR 12,000 onboarding deposit.",
                    evidence_file_path="/uploads/scam_deposit_wire.pdf",
                    evidence_file_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                    status="accepted",
                    admin_notes="Evidence verified against banking deposit slips.",
                    reviewed_by_id=admin_user.id,
                )
                db.add(report)
                db.commit()
                db.refresh(report)

            bl_entry = BlacklistEntry(
                entity_type="domain",
                identifier="scam-careers-recruitment.com",
                reason="Advance fee fraud soliciting mandatory onboarding kit deposits",
                evidence_summary="Backed by verified candidate wire slips and scam offer letters.",
                status="active",
                is_active=True,
                added_by_id=admin_user.id,
                source_fraud_report_id=report.id,
                evidence_report_ids_json=json.dumps([report.id]),
                evidence_count=1,
            )
            db.add(bl_entry)
            db.commit()

    finally:
        if should_close:
            db.close()
