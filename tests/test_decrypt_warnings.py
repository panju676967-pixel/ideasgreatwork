"""Decryption failures must be logged (id + error class only), never hidden and never leak data."""

import base64
import json
import logging
import os
import secrets
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.fernet import Fernet

from app.core.config import settings
from app.core.constants import OfferStatus, UserRole
from app.core.security import create_access_token, encrypt_data
from app.models.models import Offer, User
from app.services.offer_service import get_candidate_offer_detail


def other_key() -> str:
    return base64.urlsafe_b64encode(os.urandom(32)).decode()


@pytest.fixture
def owner(db_session):
    user = User(
        email=f"owner-{secrets.token_hex(3)}@test.example",
        full_name="Owner",
        hashed_password="hash",
        role=UserRole.CANDIDATE.value,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def grantee(db_session):
    user = User(
        email=f"hr-{secrets.token_hex(3)}@corp.example",
        full_name="Grantee",
        hashed_password="hash",
        role=UserRole.HR.value,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    return user


@pytest.fixture
def marker() -> str:
    """A unique plaintext value that must never appear in any log message."""
    return "PLAINTEXT-" + secrets.token_hex(8)


def make_offer(db_session, owner, ciphertext: str, status=OfferStatus.VERIFIED.value) -> Offer:
    offer = Offer(
        candidate_id=owner.id,
        company_name="Log Test Corp",
        job_title="Tester",
        file_sha256="1" * 64,
        file_name="offer.txt",
        file_path="dummy",
        mime_type="text/plain",
        file_size_bytes=10,
        status=status,
        extracted_json_encrypted=ciphertext,
    )
    db_session.add(offer)
    db_session.commit()
    db_session.refresh(offer)
    return offer


def foreign_ciphertext(marker: str) -> str:
    """Valid Fernet token written with a DIFFERENT key than the app's."""
    return Fernet(other_key().encode()).encrypt(json.dumps({"role": marker}).encode()).decode()


def assert_clean_log(caplog, *, forbidden: list[str]):
    text = "\n".join(r.getMessage() + " " + str(r.args) + (r.exc_text or "") for r in caplog.records)
    for value in forbidden:
        assert value not in text


def decrypt_warnings(caplog):
    return [r for r in caplog.records if r.levelno == logging.WARNING and "Could not decrypt" in r.getMessage()]


def test_offer_detail_logs_warning_on_undecryptable_data(db_session, owner, marker, caplog):
    cipher = foreign_ciphertext(marker)
    offer = make_offer(db_session, owner, cipher)
    with caplog.at_level(logging.WARNING, logger="offertrust"):
        detail = get_candidate_offer_detail(db_session, offer.id, owner)
    # Same behavior as before: no error, data simply missing
    assert detail.id == offer.id
    warnings = decrypt_warnings(caplog)
    assert len(warnings) == 1
    assert f"offer_id={offer.id}" in warnings[0].getMessage()
    assert "InvalidToken" in warnings[0].getMessage()
    assert_clean_log(caplog, forbidden=[cipher, marker, settings.ENCRYPTION_KEY, settings.JWT_SECRET])


def test_offer_detail_logs_warning_on_corrupt_ciphertext(db_session, owner, caplog):
    garbage = "gAAAA" + secrets.token_urlsafe(40)
    offer = make_offer(db_session, owner, garbage)
    with caplog.at_level(logging.WARNING, logger="offertrust"):
        get_candidate_offer_detail(db_session, offer.id, owner)
    assert len(decrypt_warnings(caplog)) == 1
    assert_clean_log(caplog, forbidden=[garbage, settings.ENCRYPTION_KEY])


def test_offer_detail_valid_data_logs_nothing(db_session, owner, marker, caplog):
    cipher = encrypt_data(json.dumps({"company_name": "Log Test Corp", "role": marker}))
    offer = make_offer(db_session, owner, cipher)
    with caplog.at_level(logging.WARNING, logger="offertrust"):
        get_candidate_offer_detail(db_session, offer.id, owner)
    assert decrypt_warnings(caplog) == []


def test_analyze_offer_logs_warning_on_undecryptable_data(client, db_session, owner, marker, caplog, tmp_path):
    cipher = foreign_ciphertext(marker)
    offer = make_offer(db_session, owner, cipher)
    offer.file_path = str(tmp_path / "missing.txt")
    db_session.commit()
    token = create_access_token({"sub": owner.email, "role": owner.role, "uid": owner.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "test-csrf")
    with caplog.at_level(logging.WARNING, logger="offertrust"):
        res = client.post(f"/api/offers/{offer.id}/analyze", headers={"X-CSRF-Token": "test-csrf"})
    assert res.status_code == 200, res.text
    warnings = decrypt_warnings(caplog)
    assert len(warnings) == 1
    assert f"offer_id={offer.id}" in warnings[0].getMessage()
    assert_clean_log(caplog, forbidden=[cipher, marker, settings.ENCRYPTION_KEY])


def grant_and_view(client, owner, grantee, offer):
    owner_token = create_access_token({"sub": owner.email, "role": owner.role, "uid": owner.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, owner_token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "test-csrf")
    exp = (datetime.now(UTC) + timedelta(days=5)).isoformat()
    res = client.post(
        f"/api/offers/{offer.id}/consents",
        json={"grantee_email": grantee.email, "allowed_fields": ["role", "location"], "expires_at": exp},
        headers={"X-CSRF-Token": "test-csrf"},
    )
    assert res.status_code == 201, res.text
    grantee_token = create_access_token({"sub": grantee.email, "role": grantee.role, "uid": grantee.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, grantee_token)
    return client.get(f"/api/shared/{offer.id}")


def test_shared_offer_logs_warning_on_undecryptable_data(client, db_session, owner, grantee, marker, caplog):
    cipher = foreign_ciphertext(marker)
    offer = make_offer(db_session, owner, cipher)
    with caplog.at_level(logging.WARNING, logger="offertrust"):
        res = grant_and_view(client, owner, grantee, offer)
    # Unchanged behavior: still 200, falls back to the non-encrypted offer columns
    assert res.status_code == 200
    assert res.json()["fields"]["role"] == "Tester"
    warnings = decrypt_warnings(caplog)
    assert len(warnings) == 1
    message = warnings[0].getMessage()
    assert f"offer_id={offer.id}" in message
    assert "consent_grant_id=" in message
    assert_clean_log(caplog, forbidden=[cipher, marker, settings.ENCRYPTION_KEY, grantee.email])
    assert marker not in res.text


def test_shared_offer_valid_data_logs_nothing(client, db_session, owner, grantee, marker, caplog):
    cipher = encrypt_data(json.dumps({"role": marker, "location": "Pune"}))
    offer = make_offer(db_session, owner, cipher)
    with caplog.at_level(logging.WARNING, logger="offertrust"):
        res = grant_and_view(client, owner, grantee, offer)
    assert res.status_code == 200
    assert res.json()["fields"]["role"] == marker
    assert decrypt_warnings(caplog) == []
