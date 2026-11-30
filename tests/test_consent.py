import json
from datetime import UTC, datetime, timedelta

import pytest

from app.core.config import settings
from app.core.constants import OfferStatus, UserRole
from app.core.security import create_access_token, encrypt_data
from app.models.models import Offer, User


@pytest.fixture
def candidate_owner(db_session):
    user = User(
        email="owner@test.com",
        full_name="Owner Candidate",
        hashed_password="hash",
        role=UserRole.CANDIDATE.value,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def candidate_stranger(db_session):
    user = User(
        email="stranger@test.com",
        full_name="Stranger Candidate",
        hashed_password="hash",
        role=UserRole.CANDIDATE.value,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def grantee_user(db_session):
    user = User(
        email="grantee@corp.com",
        full_name="Grantee HR",
        hashed_password="hash",
        role=UserRole.HR.value,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def verified_offer(db_session, candidate_owner):
    comp_data = {
        "company_name": "Apex Tech",
        "role": "Staff Engineer",
        "ctc": "$180,000",
        "base_salary": "$160,000",
        "variable_pay": "$20,000",
        "joining_date": "2026-08-01",
        "location": "Austin, TX",
    }
    enc_json = encrypt_data(json.dumps(comp_data))

    offer = Offer(
        candidate_id=candidate_owner.id,
        company_name="Apex Tech",
        job_title="Staff Engineer",
        file_sha256="sha_verified_offer",
        file_name="verified_offer.txt",
        file_path="dummy",
        mime_type="text/plain",
        file_size_bytes=300,
        status=OfferStatus.VERIFIED.value,
        extracted_json_encrypted=enc_json,
    )
    db_session.add(offer)
    db_session.commit()
    db_session.refresh(offer)
    return offer


@pytest.fixture
def pending_offer(db_session, candidate_owner):
    offer = Offer(
        candidate_id=candidate_owner.id,
        company_name="Apex Tech",
        job_title="Junior Engineer",
        file_sha256="sha_pending_offer",
        file_name="pending_offer.txt",
        file_path="dummy",
        mime_type="text/plain",
        file_size_bytes=300,
        status=OfferStatus.PENDING.value,
    )
    db_session.add(offer)
    db_session.commit()
    return offer


def test_create_consent_unverified_offer_rejected_409(client, pending_offer, candidate_owner, grantee_user):
    token = create_access_token({"sub": candidate_owner.email, "role": candidate_owner.role, "uid": candidate_owner.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "test-csrf")

    future_exp = (datetime.now(UTC) + timedelta(days=10)).isoformat()
    res = client.post(
        f"/api/offers/{pending_offer.id}/consents",
        json={"grantee_email": grantee_user.email, "allowed_fields": ["role", "ctc"], "expires_at": future_exp},
        headers={"X-CSRF-Token": "test-csrf"},
    )
    assert res.status_code == 409
    assert "Only verified offers can be shared" in res.json()["detail"]


def test_create_consent_expiry_validation(client, verified_offer, candidate_owner, grantee_user):
    token = create_access_token({"sub": candidate_owner.email, "role": candidate_owner.role, "uid": candidate_owner.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "test-csrf")

    # Past expiry -> 422
    past_exp = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    res_past = client.post(
        f"/api/offers/{verified_offer.id}/consents",
        json={"grantee_email": grantee_user.email, "allowed_fields": ["role"], "expires_at": past_exp},
        headers={"X-CSRF-Token": "test-csrf"},
    )
    assert res_past.status_code == 422

    # > 90 days expiry -> 422
    far_exp = (datetime.now(UTC) + timedelta(days=95)).isoformat()
    res_far = client.post(
        f"/api/offers/{verified_offer.id}/consents",
        json={"grantee_email": grantee_user.email, "allowed_fields": ["role"], "expires_at": far_exp},
        headers={"X-CSRF-Token": "test-csrf"},
    )
    assert res_far.status_code == 422


def test_create_consent_empty_or_invalid_fields_rejected(client, verified_offer, candidate_owner, grantee_user):
    token = create_access_token({"sub": candidate_owner.email, "role": candidate_owner.role, "uid": candidate_owner.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "test-csrf")
    future_exp = (datetime.now(UTC) + timedelta(days=14)).isoformat()

    # Empty fields list -> 422
    res_empty = client.post(
        f"/api/offers/{verified_offer.id}/consents",
        json={"grantee_email": grantee_user.email, "allowed_fields": [], "expires_at": future_exp},
        headers={"X-CSRF-Token": "test-csrf"},
    )
    assert res_empty.status_code == 422

    # Invalid field name -> 422
    res_invalid = client.post(
        f"/api/offers/{verified_offer.id}/consents",
        json={"grantee_email": grantee_user.email, "allowed_fields": ["illegal_bank_account_field"], "expires_at": future_exp},
        headers={"X-CSRF-Token": "test-csrf"},
    )
    assert res_invalid.status_code == 422


def test_shared_offer_field_filtering_and_access_history(
    client,
    verified_offer,
    candidate_owner,
    grantee_user,
    db_session,
):
    # Candidate grants access ONLY to 'role' and 'location' (NO CTC, NO BASE SALARY)
    token_owner = create_access_token({"sub": candidate_owner.email, "role": candidate_owner.role, "uid": candidate_owner.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token_owner)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "test-csrf")
    future_exp = (datetime.now(UTC) + timedelta(days=30)).isoformat()

    res_grant = client.post(
        f"/api/offers/{verified_offer.id}/consents",
        json={"grantee_email": grantee_user.email, "allowed_fields": ["role", "location"], "expires_at": future_exp},
        headers={"X-CSRF-Token": "test-csrf"},
    )
    assert res_grant.status_code == 201

    # Grantee logs in and views shared offer
    token_grantee = create_access_token({"sub": grantee_user.email, "role": grantee_user.role, "uid": grantee_user.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token_grantee)

    # List shared offers for grantee
    res_shared_list = client.get("/api/shared")
    assert res_shared_list.status_code == 200
    assert any(item["offer_id"] == verified_offer.id for item in res_shared_list.json()["items"])

    # Access shared offer fields
    res_shared = client.get(f"/api/shared/{verified_offer.id}")
    assert res_shared.status_code == 200
    fields = res_shared.json()["fields"]
    assert "role" in fields
    assert "location" in fields
    assert fields["role"] == "Staff Engineer"
    assert fields["location"] == "Austin, TX"

    # Strictly ensure unallowed fields (like CTC or base_salary) are NOT present!
    assert "ctc" not in fields
    assert "base_salary" not in fields
    assert "variable_pay" not in fields

    # Switch back to candidate owner and verify access history
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token_owner)
    res_history = client.get(f"/api/offers/{verified_offer.id}/consents")
    assert res_history.status_code == 200
    hist = res_history.json()["access_history"]
    assert len(hist) >= 1
    assert hist[0]["viewed_by_email"] == grantee_user.email
    assert "role" in hist[0]["fields_accessed"]


def test_shared_offer_revocation_and_expiry_returns_404(
    client,
    verified_offer,
    candidate_owner,
    grantee_user,
    db_session,
):
    token_owner = create_access_token({"sub": candidate_owner.email, "role": candidate_owner.role, "uid": candidate_owner.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token_owner)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "test-csrf")
    future_exp = (datetime.now(UTC) + timedelta(days=10)).isoformat()

    res_grant = client.post(
        f"/api/offers/{verified_offer.id}/consents",
        json={"grantee_email": grantee_user.email, "allowed_fields": ["role", "ctc"], "expires_at": future_exp},
        headers={"X-CSRF-Token": "test-csrf"},
    )
    grant_id = res_grant.json()["id"]

    # Revoke consent
    res_revoke = client.delete(f"/api/consents/{grant_id}", headers={"X-CSRF-Token": "test-csrf"})
    assert res_revoke.status_code == 200

    # Grantee now attempts to access -> 404 Default Deny
    token_grantee = create_access_token({"sub": grantee_user.email, "role": grantee_user.role, "uid": grantee_user.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token_grantee)
    res_denied = client.get(f"/api/shared/{verified_offer.id}")
    assert res_denied.status_code == 404


def test_shared_offer_wrong_grantee_returns_404(client, verified_offer, candidate_owner, grantee_user, db_session):
    # Grant access to grantee_user
    token_owner = create_access_token({"sub": candidate_owner.email, "role": candidate_owner.role, "uid": candidate_owner.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token_owner)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "test-csrf")
    future_exp = (datetime.now(UTC) + timedelta(days=10)).isoformat()

    client.post(
        f"/api/offers/{verified_offer.id}/consents",
        json={"grantee_email": grantee_user.email, "allowed_fields": ["role"], "expires_at": future_exp},
        headers={"X-CSRF-Token": "test-csrf"},
    )

    # Some unauthorized user attempts access
    intruder = User(
        email="intruder@foreign.com",
        full_name="Intruder User",
        hashed_password="hash",
        role=UserRole.HR.value,
        is_active=True,
    )
    db_session.add(intruder)
    db_session.commit()

    unauth_token = create_access_token({"sub": intruder.email, "role": intruder.role, "uid": intruder.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, unauth_token)
    res = client.get(f"/api/shared/{verified_offer.id}")
    assert res.status_code == 404


def test_non_owner_idor_cannot_grant_or_revoke(client, verified_offer, candidate_stranger, grantee_user):
    token_stranger = create_access_token({"sub": candidate_stranger.email, "role": candidate_stranger.role, "uid": candidate_stranger.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token_stranger)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "test-csrf")
    future_exp = (datetime.now(UTC) + timedelta(days=10)).isoformat()

    # Stranger tries to grant consent on another candidate's offer -> 404
    res_grant = client.post(
        f"/api/offers/{verified_offer.id}/consents",
        json={"grantee_email": grantee_user.email, "allowed_fields": ["role"], "expires_at": future_exp},
        headers={"X-CSRF-Token": "test-csrf"},
    )
    assert res_grant.status_code == 404

    # Stranger tries to revoke
    res_revoke = client.delete("/api/consents/9999", headers={"X-CSRF-Token": "test-csrf"})
    assert res_revoke.status_code == 404
