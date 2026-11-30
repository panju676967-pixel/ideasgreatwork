import pytest

from app.core.config import settings
from app.core.constants import OfferStatus, UserRole
from app.core.hashing import compute_sha256, compute_simhash
from app.core.security import create_access_token
from app.models.models import BlacklistEntry, Company, FraudReport, Offer, User
from app.services.report_blacklist_service import report_limiter

VALID_PDF_BYTES = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n"
VALID_TXT_BYTES = b"This is verified documentary evidence confirming fraud."


@pytest.fixture(autouse=True)
def reset_limiter():
    report_limiter.reset()
    yield
    report_limiter.reset()


@pytest.fixture
def admin_user(db_session):
    user = User(
        email="platform.admin@example.com",
        full_name="Platform Administrator",
        hashed_password="hashed_pass",
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def candidate_user(db_session):
    user = User(
        email="candidate.user@example.com",
        full_name="Candidate John",
        hashed_password="hashed_pass",
        role=UserRole.CANDIDATE.value,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def hr_user(db_session, test_company):
    user = User(
        email="hr@trustedcorp.com",
        full_name="TrustedCorp HR",
        hashed_password="hashed_pass",
        role=UserRole.HR.value,
        company_id=test_company.id,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def test_company(db_session):
    comp = Company(name="TrustedCorp Inc.", domain="trustedcorp.com", is_verified=True)
    db_session.add(comp)
    db_session.commit()
    db_session.refresh(comp)
    return comp


@pytest.fixture
def test_offer(db_session, candidate_user, test_company):
    offer = Offer(
        candidate_id=candidate_user.id,
        company_id=test_company.id,
        company_name=test_company.name,
        job_title="Security Engineer",
        file_sha256=compute_sha256(b"Security Engineer Offer Letter Details"),
        simhash=compute_simhash("Security Engineer Offer Letter Details"),
        file_name="security_offer.txt",
        file_path="dummy",
        mime_type="text/plain",
        file_size_bytes=400,
        status=OfferStatus.PENDING.value,
        trust_score=90.0,
        verdict="Likely Genuine",
    )
    db_session.add(offer)
    db_session.commit()
    db_session.refresh(offer)
    return offer


def auth_client(client, user):
    token = create_access_token({"sub": user.email, "role": user.role, "uid": user.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "csrf-test")


# 1. Report submission tests

def test_submit_report_success_with_evidence(client, candidate_user, test_offer):
    auth_client(client, candidate_user)

    res = client.post(
        "/api/reports",
        data={
            "target_type": "offer",
            "target_id": test_offer.id,
            "reason": "Advance fee deposit requested",
            "description": "The sender asked for a 5000 INR equipment deposit before issuing the appointment letter.",
        },
        files={"evidence_file": ("evidence.pdf", VALID_PDF_BYTES, "application/pdf")},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res.status_code == 201
    data = res.json()
    assert data["target_type"] == "offer"
    assert data["target_id"] == test_offer.id
    assert data["status"] == "submitted"
    assert data["evidence_file_path"] is not None
    assert data["evidence_file_sha256"] is not None


def test_submit_report_short_description_rejected(client, candidate_user, test_offer):
    auth_client(client, candidate_user)

    res = client.post(
        "/api/reports",
        data={
            "target_type": "offer",
            "target_id": test_offer.id,
            "description": "Too short",
        },
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res.status_code == 422


def test_submit_report_bad_magic_bytes_rejected(client, candidate_user, test_offer):
    auth_client(client, candidate_user)

    # File claims to be PDF but magic bytes are not PDF
    res = client.post(
        "/api/reports",
        data={
            "target_type": "offer",
            "target_id": test_offer.id,
            "description": "The offer demands payment into a personal UPI ID immediately.",
        },
        files={"evidence_file": ("fake_doc.pdf", b"PLAIN_TEXT_NOT_PDF_HEADER", "application/pdf")},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res.status_code == 415


def test_submit_duplicate_open_report_rejected(client, candidate_user, test_offer):
    auth_client(client, candidate_user)

    data = {
        "target_type": "offer",
        "target_id": test_offer.id,
        "description": "Duplicate reporting of payment scam within short timeframe.",
    }
    res1 = client.post("/api/reports", data=data, headers={"X-CSRF-Token": "csrf-test"})
    assert res1.status_code == 201

    # Attempting to submit another open report against the same target
    res2 = client.post("/api/reports", data=data, headers={"X-CSRF-Token": "csrf-test"})
    assert res2.status_code == 409
    assert "already been submitted" in res2.json()["detail"]


def test_submit_report_rate_limit(client, candidate_user):
    auth_client(client, candidate_user)

    # 5 reports allowed per hour
    for i in range(1, 6):
        res = client.post(
            "/api/reports",
            data={
                "target_type": "company",
                "target_id": i + 100,
                "description": f"Scam enterprise #{i} operating fraudulent recruitment campaign.",
            },
            headers={"X-CSRF-Token": "csrf-test"},
        )
        assert res.status_code == 201

    # 6th report exceeds sliding window limit
    res6 = client.post(
        "/api/reports",
        data={
            "target_type": "company",
            "target_id": 999,
            "description": "Another fraudulent enterprise attempting to solicit money.",
        },
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res6.status_code == 429
    assert "rate limit exceeded" in res6.json()["detail"].lower()


# 2. Admin review of reports

def test_admin_list_and_review_reports(client, admin_user, candidate_user, test_offer):
    # Candidate submits report
    auth_client(client, candidate_user)
    res_sub = client.post(
        "/api/reports",
        data={
            "target_type": "offer",
            "target_id": test_offer.id,
            "description": "Fake recruiter requesting advance security deposit for laptop.",
        },
        headers={"X-CSRF-Token": "csrf-test"},
    )
    report_id = res_sub.json()["id"]

    # Non-admin forbidden from listing or reviewing
    auth_client(client, candidate_user)
    res_forbidden = client.get("/api/admin/reports")
    assert res_forbidden.status_code == 403

    res_forbidden_rev = client.post(
        f"/api/admin/reports/{report_id}/review",
        json={"decision": "accepted", "note": "Verified scam activity"},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res_forbidden_rev.status_code == 403

    # Admin lists reports
    auth_client(client, admin_user)
    res_list = client.get("/api/admin/reports?status_filter=submitted")
    assert res_list.status_code == 200
    reports = res_list.json()["items"]
    assert any(r["id"] == report_id for r in reports)

    # Admin reviews and accepts report
    res_review = client.post(
        f"/api/admin/reports/{report_id}/review",
        json={"decision": "accepted", "note": "Scam pattern confirmed via domain mismatch."},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res_review.status_code == 200
    assert res_review.json()["status"] == "accepted"
    assert res_review.json()["admin_notes"] == "Scam pattern confirmed via domain mismatch."


# 3. Blacklist creation & verification requirements

def test_create_blacklist_entry_without_evidence_rejected(client, admin_user, candidate_user, db_session):
    # Create an accepted report WITHOUT evidence file
    report = FraudReport(
        reporter_id=candidate_user.id,
        target_type="company",
        target_id=888,
        reason="Scam recruiter",
        description="Recruiter contacted via telegram asking for funds.",
        evidence_file_path=None,
        evidence_file_sha256=None,
        status="accepted",
    )
    db_session.add(report)
    db_session.commit()

    auth_client(client, admin_user)
    res = client.post(
        "/api/admin/blacklist",
        json={
            "entity_type": "organization",
            "identifier": "FakeHiringAgency Corp",
            "reason": "Recruitment fraud soliciting advance fees",
            "evidence_report_ids": [report.id],
        },
        headers={"X-CSRF-Token": "csrf-test"},
    )
    # Must fail because report lacks evidence file
    assert res.status_code == 422
    assert "verified evidence files" in res.json()["detail"]


def test_create_blacklist_entry_success(client, admin_user, candidate_user, db_session):
    # Create an accepted report WITH verified evidence file
    report = FraudReport(
        reporter_id=candidate_user.id,
        target_type="company",
        target_id=889,
        reason="Phishing domain",
        description="Fake google careers recruitment domain soliciting documents.",
        evidence_file_path="/uploads/evidence_fake.pdf",
        evidence_file_sha256="abc123sha256",
        status="accepted",
    )
    db_session.add(report)
    db_session.commit()

    auth_client(client, admin_user)
    res = client.post(
        "/api/admin/blacklist",
        json={
            "entity_type": "domain",
            "identifier": "scam-google-careers.com",
            "reason": "Forged domain imitating corporate recruitment",
            "evidence_summary": "Documentary proof submitted by candidate",
            "evidence_report_ids": [report.id],
        },
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res.status_code == 201
    data = res.json()
    assert data["identifier"] == "scam-google-careers.com"
    assert data["entity_type"] == "domain"
    assert data["status"] == "active"
    assert data["evidence_count"] == 1


# 4. Appeal and resolution lifecycle

def test_blacklist_appeal_and_resolution(client, admin_user, hr_user, candidate_user, db_session):
    # Setup active blacklist entry
    entry = BlacklistEntry(
        entity_type="organization",
        identifier="Contested Firm Ltd",
        reason="Reported for fake certificates",
        evidence_summary="Candidate screenshot evidence",
        status="active",
        is_active=True,
        added_by_id=admin_user.id,
        evidence_count=1,
    )
    db_session.add(entry)
    db_session.commit()
    db_session.refresh(entry)

    # Any authenticated user submits appeal
    auth_client(client, hr_user)
    res_appeal = client.post(
        f"/api/blacklist/{entry.id}/appeal",
        json={"appeal_note": "This was a misunderstanding caused by an impersonator on Telegram."},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res_appeal.status_code == 200

    db_session.refresh(entry)
    assert entry.status == "under_appeal"
    assert "impersonator on Telegram" in entry.appeal_notes

    # Non-admin cannot resolve
    auth_client(client, candidate_user)
    res_forbid_resolve = client.post(
        f"/api/admin/blacklist/{entry.id}/resolve",
        json={"resolution": "remove", "note": "Candidate cannot resolve"},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res_forbid_resolve.status_code == 403

    # Admin resolves with 'uphold'
    auth_client(client, admin_user)
    res_uphold = client.post(
        f"/api/admin/blacklist/{entry.id}/resolve",
        json={"resolution": "uphold", "note": "Impersonation claim unverified."},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res_uphold.status_code == 200
    db_session.refresh(entry)
    assert entry.status == "active"
    assert entry.is_active is True

    # Admin resolves with 'remove'
    res_remove = client.post(
        f"/api/admin/blacklist/{entry.id}/resolve",
        json={"resolution": "remove", "note": "Legitimate business verified."},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res_remove.status_code == 200
    db_session.refresh(entry)
    assert entry.status == "removed"
    assert entry.is_active is False


# 5. Public blacklist endpoint tests (privacy, masking, no leaks)

def test_public_blacklist_privacy_and_masking(client, admin_user, db_session):
    # Setup active entries and removed entry
    e_email = BlacklistEntry(
        entity_type="email",
        identifier="fraudster@scamjobs.com",
        reason="Impersonating HR executive",
        evidence_summary="Secret evidence report #1024 /uploads/secret_pass.pdf",
        status="active",
        is_active=True,
        added_by_id=admin_user.id,
        evidence_count=2,
    )
    e_phone = BlacklistEntry(
        entity_type="phone",
        identifier="+919876543210",
        reason="WhatsApp scam recruiter",
        evidence_summary="Secret call logs",
        status="active",
        is_active=True,
        added_by_id=admin_user.id,
        evidence_count=1,
    )
    e_removed = BlacklistEntry(
        entity_type="organization",
        identifier="Vindicated Company",
        reason="Wrongfully accused",
        evidence_summary="None",
        status="removed",
        is_active=False,
        added_by_id=admin_user.id,
        evidence_count=1,
    )
    db_session.add_all([e_email, e_phone, e_removed])
    db_session.commit()

    # Public endpoint without authentication
    client.cookies.clear()
    res = client.get("/api/blacklist")
    assert res.status_code == 200
    data = res.json()
    items = data["items"]

    # Removed entry must NOT appear
    identifiers = [it["identifier"] for it in items]
    assert "Vindicated Company" not in identifiers

    # Privacy verification: no internal fields or reporter info leaked
    for item in items:
        assert "evidence_file_path" not in item
        assert "evidence_summary" not in item
        assert "reporter_id" not in item
        assert "added_by_id" not in item
        assert "added_at" in item

    # Masking verification
    email_item = next(it for it in items if it["entity_type"] == "email")
    assert email_item["identifier"] == "f***@scamjobs.com"

    phone_item = next(it for it in items if it["entity_type"] == "phone")
    assert "-***-***-" in phone_item["identifier"]
    assert "+91" in phone_item["identifier"]


# 6. Fraud detection & Offer response integration

def test_blacklisted_company_triggers_fraud_signal_and_offer_flag(client, admin_user, candidate_user, db_session):
    # Add an active blacklist entry
    bl = BlacklistEntry(
        entity_type="organization",
        identifier="Scamtech Solutions",
        reason="Confirmed fake appointment letters and registration fee scam",
        evidence_summary="Multi-candidate reports",
        status="active",
        is_active=True,
        added_by_id=admin_user.id,
        evidence_count=3,
    )
    db_session.add(bl)
    db_session.commit()

    # Candidate uploads an offer from Scamtech Solutions
    auth_client(client, candidate_user)
    scam_offer_text = (
        "Offer of Employment\n"
        "Company: Scamtech Solutions\n"
        "Role: Junior Developer\n"
        "CTC: INR 6,00,000 per annum\n"
        "Joining Date: 2026-12-01\n"
        "Offer Date: 2026-11-20\n"
        "HR Contact: hr@scamtechsolutions.com\n"
    )
    res_upload = client.post(
        "/api/offers",
        files={"file": ("offer.txt", scam_offer_text.encode(), "text/plain")},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res_upload.status_code == 201
    offer_id = res_upload.json()["id"]

    # Fetch detail
    res_detail = client.get(f"/api/offers/{offer_id}")
    assert res_detail.status_code == 200
    detail = res_detail.json()

    # Verification: blacklisted flag is True, trust score penalized, verdict Likely Fake
    assert detail["blacklisted"] is True
    assert detail["verdict"] == "Likely Fake"
    assert detail["trust_score"] <= 30.0

    analysis = detail["analysis"]
    assert analysis is not None
    bl_signal = next(s for s in analysis["signals"] if s["name"] == "blacklisted_company")
    assert bl_signal["triggered"] is True
    assert bl_signal["severity"] == "critical"

    # Also verify in offer listing
    res_list = client.get("/api/offers")
    assert res_list.status_code == 200
    offer_in_list = next(o for o in res_list.json()["items"] if o["id"] == offer_id)
    assert offer_in_list["blacklisted"] is True


# 7. Full End-to-End Integration Test Lifecycle:
# Candidate uploads offer -> auto analyzed -> matching HR verifies ->
# candidate creates consent -> grantee views allowed fields -> candidate revokes -> grantee denied

def test_full_offer_lifecycle_e2e(client, db_session):
    # Setup company
    company = Company(name="Enterprise Global Ltd.", domain="enterpriseglobal.com", is_verified=True)
    db_session.add(company)
    db_session.commit()

    # Setup candidate
    candidate = User(
        email="e2e_candidate@test.com",
        full_name="Alice Candidate",
        hashed_password="hashed_pass",
        role=UserRole.CANDIDATE.value,
        is_active=True,
    )
    # Setup HR
    hr = User(
        email="hr@enterpriseglobal.com",
        full_name="Bob HR",
        hashed_password="hashed_pass",
        role=UserRole.HR.value,
        company_id=company.id,
        is_active=True,
    )
    # Setup prospective Employer / Grantee
    grantee = User(
        email="recruiter@futureemployer.com",
        full_name="Carol Grantee Recruiter",
        hashed_password="hashed_pass",
        role=UserRole.HR.value,
        is_active=True,
    )
    db_session.add_all([candidate, hr, grantee])
    db_session.commit()

    # Step A: Candidate uploads offer
    auth_client(client, candidate)
    offer_content = (
        "Offer of Employment\n"
        "Company: Enterprise Global Ltd.\n"
        "Date of Issue: 2026-11-15\n"
        "Position: Lead Platform Engineer\n"
        "Annual CTC: INR 35,00,000\n"
        "Base Salary: INR 28,00,000\n"
        "Variable Pay: INR 7,00,000\n"
        "Joining Date: 2027-01-10\n"
        "Work Location: Bengaluru, India\n"
        "HR Representative: Bob HR\n"
        "HR Email: hr@enterpriseglobal.com\n"
    )
    res_upload = client.post(
        "/api/offers",
        files={"file": ("appointment_letter.txt", offer_content.encode(), "text/plain")},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res_upload.status_code == 201
    offer_id = res_upload.json()["id"]

    # Automated fraud analysis ran on upload
    res_cand_view = client.get(f"/api/offers/{offer_id}")
    assert res_cand_view.status_code == 200
    assert res_cand_view.json()["status"] == OfferStatus.PENDING.value
    assert res_cand_view.json()["verdict"] == "Likely Genuine"

    # Step B: Candidate attempts to share unverified offer -> rejected with 409
    res_premature_share = client.post(
        f"/api/offers/{offer_id}/consents",
        json={
            "grantee_email": grantee.email,
            "allowed_fields": ["role", "company_name", "ctc"],
            "expires_at": "2027-01-01T00:00:00Z",
        },
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res_premature_share.status_code == 409

    # Step C: Matching HR reviews queue and verifies offer
    auth_client(client, hr)
    res_queue = client.get("/api/hr/queue")
    assert res_queue.status_code == 200
    assert any(q["id"] == offer_id for q in res_queue.json()["items"])

    res_verify = client.post(
        f"/api/offers/{offer_id}/verify",
        json={"decision": "confirm", "note": "Offer verified against HRMS offer repository."},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res_verify.status_code == 200
    assert res_verify.json()["status"] == "authentic"
    assert res_verify.json()["stamp_valid"] is True

    # Step D: Candidate creates consent grant for Grantee with selected fields
    auth_client(client, candidate)
    res_grant = client.post(
        f"/api/offers/{offer_id}/consents",
        json={
            "grantee_email": grantee.email,
            "allowed_fields": ["role", "company_name", "ctc", "joining_date"],
            "expires_at": "2027-01-01T00:00:00Z",
        },
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res_grant.status_code == 201
    grant_id = res_grant.json()["id"]

    # Candidate lists grants
    res_grants_list = client.get(f"/api/offers/{offer_id}/consents")
    assert res_grants_list.status_code == 200
    assert len(res_grants_list.json()["grants"]) == 1

    # Step E: Grantee logs in and views shared offer
    auth_client(client, grantee)
    res_shared_list = client.get("/api/shared")
    assert res_shared_list.status_code == 200
    assert any(s["offer_id"] == offer_id for s in res_shared_list.json()["items"])

    res_shared_detail = client.get(f"/api/shared/{offer_id}")
    assert res_shared_detail.status_code == 200
    shared_data = res_shared_detail.json()

    # Grantee gets ONLY allowed fields, decrypted on the fly
    fields = shared_data["fields"]
    assert "role" in fields
    assert "company_name" in fields
    assert "ctc" in fields
    assert "joining_date" in fields
    # Unallowed fields are not present
    assert "base_salary" not in fields
    assert "variable_pay" not in fields
    # File paths, hashes, internal metadata are NEVER exposed
    assert "file_path" not in shared_data
    assert "file_sha256" not in shared_data

    # Step F: Candidate revokes consent
    auth_client(client, candidate)
    res_revoke = client.delete(f"/api/consents/{grant_id}", headers={"X-CSRF-Token": "csrf-test"})
    assert res_revoke.status_code == 200

    # Step G: Grantee attempts access after revocation -> 404 Not Found (anti-enumeration)
    auth_client(client, grantee)
    res_denied = client.get(f"/api/shared/{offer_id}")
    assert res_denied.status_code == 404
