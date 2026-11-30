import pytest

from app.core.config import settings
from app.core.constants import OfferStatus, UserRole
from app.core.hashing import compute_sha256, compute_simhash
from app.core.security import create_access_token
from app.models.models import BlacklistEntry, Company, Offer, User, Verification
from tests.test_offers import GENUINE_OFFER


@pytest.fixture
def company_acme(db_session):
    comp = Company(name="Acme Technologies Inc.", domain="acme.com", is_verified=True)
    db_session.add(comp)
    db_session.commit()
    db_session.refresh(comp)
    return comp


@pytest.fixture
def company_globex(db_session):
    comp = Company(name="Globex Corp", domain="globex.com", is_verified=True)
    db_session.add(comp)
    db_session.commit()
    db_session.refresh(comp)
    return comp


@pytest.fixture
def candidate_user(db_session):
    cand = User(
        email="alex.candidate@example.com",
        full_name="Alex Mercer",
        hashed_password="hashed_pass",
        role=UserRole.CANDIDATE.value,
        is_active=True,
    )
    db_session.add(cand)
    db_session.commit()
    return cand


@pytest.fixture
def acme_hr(db_session, company_acme):
    hr = User(
        email="hr@acme.com",
        full_name="Acme HR",
        hashed_password="hashed_pass",
        role=UserRole.HR.value,
        company_id=company_acme.id,
        is_active=True,
    )
    db_session.add(hr)
    db_session.commit()
    return hr


@pytest.fixture
def globex_hr(db_session, company_globex):
    hr = User(
        email="hr@globex.com",
        full_name="Globex HR",
        hashed_password="hashed_pass",
        role=UserRole.HR.value,
        company_id=company_globex.id,
        is_active=True,
    )
    db_session.add(hr)
    db_session.commit()
    return hr


@pytest.fixture
def acme_offer(db_session, candidate_user, company_acme):
    offer = Offer(
        candidate_id=candidate_user.id,
        company_id=company_acme.id,
        company_name=company_acme.name,
        job_title="Software Architect",
        file_sha256=compute_sha256(GENUINE_OFFER.encode()),
        simhash=compute_simhash(GENUINE_OFFER),
        file_name="acme_offer.txt",
        file_path="dummy",
        mime_type="text/plain",
        file_size_bytes=500,
        status=OfferStatus.PENDING.value,
        trust_score=95.0,
        verdict="Likely Genuine",
    )
    db_session.add(offer)
    db_session.commit()
    db_session.refresh(offer)
    return offer


def test_verify_offer_matching_hr_success_confirm(client, acme_offer, acme_hr, db_session):
    token = create_access_token({"sub": acme_hr.email, "role": acme_hr.role, "uid": acme_hr.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "csrf-test")

    res = client.post(
        f"/api/offers/{acme_offer.id}/verify",
        json={"decision": "confirm", "note": "Verified against payroll database."},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["decision"] == "confirm"
    assert data["status"] == "authentic"
    assert data["stamp_valid"] is True
    assert data["hmac_stamp"] is not None

    db_session.refresh(acme_offer)
    assert acme_offer.status == OfferStatus.VERIFIED.value


def test_verify_offer_matching_hr_reject(client, acme_offer, acme_hr, db_session):
    token = create_access_token({"sub": acme_hr.email, "role": acme_hr.role, "uid": acme_hr.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "csrf-test")

    res = client.post(
        f"/api/offers/{acme_offer.id}/verify",
        json={"decision": "reject", "note": "No record of candidate interview."},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res.status_code == 200
    assert res.json()["status"] == "fraudulent"

    db_session.refresh(acme_offer)
    assert acme_offer.status == OfferStatus.REJECTED.value


def test_verify_offer_other_company_hr_returns_404(client, acme_offer, globex_hr):
    token = create_access_token({"sub": globex_hr.email, "role": globex_hr.role, "uid": globex_hr.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "csrf-test")

    res = client.post(
        f"/api/offers/{acme_offer.id}/verify",
        json={"decision": "confirm", "note": "Trying to verify another company's offer."},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res.status_code == 404


def test_verify_offer_candidate_forbidden_403(client, acme_offer, candidate_user):
    token = create_access_token({"sub": candidate_user.email, "role": candidate_user.role, "uid": candidate_user.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "csrf-test")

    res = client.post(
        f"/api/offers/{acme_offer.id}/verify",
        json={"decision": "confirm", "note": "Candidate trying to verify own offer."},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res.status_code == 403


def test_verify_offer_double_decision_blocked_409(client, acme_offer, acme_hr):
    token = create_access_token({"sub": acme_hr.email, "role": acme_hr.role, "uid": acme_hr.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "csrf-test")

    # First decision
    res1 = client.post(
        f"/api/offers/{acme_offer.id}/verify",
        json={"decision": "confirm", "note": "First verification."},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res1.status_code == 200

    # Second decision -> 409 Conflict
    res2 = client.post(
        f"/api/offers/{acme_offer.id}/verify",
        json={"decision": "reject", "note": "Second attempt."},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res2.status_code == 409


def test_verify_hmac_tamper_detection(client, acme_offer, acme_hr, db_session):
    token = create_access_token({"sub": acme_hr.email, "role": acme_hr.role, "uid": acme_hr.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "csrf-test")

    client.post(
        f"/api/offers/{acme_offer.id}/verify",
        json={"decision": "confirm", "note": "Legit verify."},
        headers={"X-CSRF-Token": "csrf-test"},
    )

    # Read verification record -> stamp_valid True
    res_valid = client.get(f"/api/offers/{acme_offer.id}/verification")
    assert res_valid.status_code == 200
    assert res_valid.json()["stamp_valid"] is True

    # Tamper with verification in DB (modify stamp)
    verif = db_session.query(Verification).filter(Verification.offer_id == acme_offer.id).first()
    verif.hmac_stamp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    db_session.commit()

    # Re-read -> stamp_valid MUST be False!
    res_tampered = client.get(f"/api/offers/{acme_offer.id}/verification")
    assert res_tampered.status_code == 200
    assert res_tampered.json()["stamp_valid"] is False


def test_verify_offer_blacklisted_company_blocked(client, acme_offer, acme_hr, db_session, candidate_user):
    # Add active blacklist entry for Acme
    blacklist = BlacklistEntry(
        entity_type="organization",
        identifier="acme.com",
        reason="Sanctioned recruitment firm",
        evidence_summary="Extensive fake offer rings",
        added_by_id=candidate_user.id,
        is_active=True,
    )
    db_session.add(blacklist)
    db_session.commit()

    token = create_access_token({"sub": acme_hr.email, "role": acme_hr.role, "uid": acme_hr.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "csrf-test")

    res = client.post(
        f"/api/offers/{acme_offer.id}/verify",
        json={"decision": "confirm", "note": "Trying to verify blacklisted entity."},
        headers={"X-CSRF-Token": "csrf-test"},
    )
    assert res.status_code == 409
    assert "active fraud blacklist entry" in res.json()["detail"]


def test_hr_queue_lists_only_matching_company_pending_offers(client, acme_offer, acme_hr, globex_hr, db_session, candidate_user, company_globex):
    # Add a pending offer for Globex as well
    globex_offer = Offer(
        candidate_id=candidate_user.id,
        company_id=company_globex.id,
        company_name=company_globex.name,
        job_title="Globex Engineer",
        file_sha256="sha_globex_queue",
        file_name="globex_offer.txt",
        file_path="dummy",
        mime_type="text/plain",
        file_size_bytes=100,
        status=OfferStatus.PENDING.value,
    )
    db_session.add(globex_offer)
    db_session.commit()

    # Acme HR checks queue -> must only see Acme offer
    token_acme = create_access_token({"sub": acme_hr.email, "role": acme_hr.role, "uid": acme_hr.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token_acme)
    res_acme = client.get("/api/hr/queue")
    assert res_acme.status_code == 200
    items_acme = res_acme.json()["items"]
    assert any(i["id"] == acme_offer.id for i in items_acme)
    assert not any(i["id"] == globex_offer.id for i in items_acme)

    # Globex HR checks queue -> must only see Globex offer
    token_globex = create_access_token({"sub": globex_hr.email, "role": globex_hr.role, "uid": globex_hr.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token_globex)
    res_globex = client.get("/api/hr/queue")
    assert res_globex.status_code == 200
    items_globex = res_globex.json()["items"]
    assert any(i["id"] == globex_offer.id for i in items_globex)
    assert not any(i["id"] == acme_offer.id for i in items_globex)
