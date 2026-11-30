"""Tests for security hardening, audit hash chaining, JWT revocation, one-time consent,
HR offer issuance, rate-limiter pruning, and built-in magic-byte active-payload blocking.
"""

import builtins
import time
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import HTTPException

from app.core.audit import record_audit_log, verify_audit_log_chain
from app.core.config import settings
from app.core.constants import AuditAction, UserRole
from app.core.limiter import InMemoryRateLimiter, register_rate_limiter, verify_rate_limiter
from app.core.security import (
    create_access_token,
    hash_password,
    mask_pii_email,
    sanitize_log_value,
    validate_safe_external_url,
)
from app.models.models import AuditLog, Company, Offer, RevokedToken, User
from app.services import extraction


def test_audit_log_hash_chain_and_tamper_detection(db_session):
    e1 = record_audit_log(
        db=db_session,
        action=AuditAction.USER_LOGIN.value,
        resource_type="auth",
        resource_id="1",
        actor_id=1,
        payload={"step": 1},
    )
    e2 = record_audit_log(
        db=db_session,
        action=AuditAction.OFFER_UPLOAD.value,
        resource_type="offer",
        resource_id="10",
        actor_id=1,
        payload={"step": 2},
    )
    assert e1.prev_hash == "0" * 64
    assert e2.prev_hash == e1.entry_hash

    valid, count = verify_audit_log_chain(db_session)
    assert valid is True
    assert count == 2

    # Tamper with payload of first entry
    e1.payload_json = '{"step": 999}'
    db_session.commit()
    valid_after_tamper, failing_id = verify_audit_log_chain(db_session)
    assert valid_after_tamper is False
    assert failing_id == e1.id


def test_admin_audit_verify_endpoint(client, db_session):
    admin = User(
        email="audit_admin@example.com",
        full_name="Audit Admin",
        hashed_password=hash_password("SecurePass123"),
        role=UserRole.ADMIN.value,
        is_active=True,
    )
    cand = User(
        email="audit_cand@example.com",
        full_name="Audit Candidate",
        hashed_password=hash_password("SecurePass123"),
        role=UserRole.CANDIDATE.value,
        is_active=True,
    )
    db_session.add_all([admin, cand])
    db_session.commit()

    record_audit_log(db=db_session, action=AuditAction.USER_LOGIN.value, resource_type="auth", resource_id=str(cand.id))

    # Candidate is forbidden
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": cand.email, "role": "candidate", "uid": cand.id}))
    assert client.get("/api/admin/audit/verify").status_code == 403

    # Admin verifies intact chain
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": admin.email, "role": "admin", "uid": admin.id}))
    res = client.get("/api/admin/audit/verify")
    assert res.status_code == 200
    assert res.json()["valid"] is True
    assert res.json()["verified_entries"] >= 1


def test_logout_revokes_jwt_jti_preventing_replay(client, db_session):
    user = User(
        email="revoke_me@example.com",
        full_name="Revoke Me",
        hashed_password=hash_password("SecurePass123"),
        role=UserRole.CANDIDATE.value,
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    token = create_access_token({"sub": user.email, "role": user.role, "uid": user.id})
    csrf = "csrf-revoke-test"
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, csrf)

    assert client.get("/api/auth/me").status_code == 200

    res_logout = client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf})
    assert res_logout.status_code == 200

    # Token must now be in RevokedToken table and rejected even if replayed via Bearer header
    assert db_session.query(RevokedToken).count() == 1
    assert db_session.query(AuditLog).filter(AuditLog.action == AuditAction.TOKEN_REVOKED.value).first() is not None

    client.cookies.clear()
    replay = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert replay.status_code == 401
    assert "revoked" in replay.json()["detail"].lower()


def test_register_and_verify_rate_limiters(client, db_session):
    register_rate_limiter.reset()
    for i in range(10):
        res = client.post(
            "/api/auth/register",
            json={
                "email": f"rl_{i}@example.com",
                "full_name": "Rate User",
                "password": "SecurePassword123",
                "role": "candidate",
            },
        )
        assert res.status_code == 201

    res11 = client.post(
        "/api/auth/register",
        json={
            "email": "rl_11@example.com",
            "full_name": "Rate User",
            "password": "SecurePassword123",
            "role": "candidate",
        },
    )
    assert res11.status_code == 429

    # Test verify_rate_limiter wired to /api/offers/{id}/verify
    verify_rate_limiter.reset()
    comp = Company(name="RateCorp", domain="ratecorp.com", is_verified=True)
    db_session.add(comp)
    db_session.flush()
    hr = User(
        email="hr@ratecorp.com",
        full_name="HR",
        hashed_password="h",
        role=UserRole.HR.value,
        company_id=comp.id,
        is_active=True,
    )
    db_session.add(hr)
    db_session.commit()

    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": hr.email, "role": "hr", "uid": hr.id}))
    client.cookies.set(settings.CSRF_COOKIE_NAME, "csrf-v")
    for _ in range(20):
        r = client.post("/api/offers/999999/verify", json={"decision": "confirm"}, headers={"X-CSRF-Token": "csrf-v"})
        assert r.status_code == 404
    r21 = client.post("/api/offers/999999/verify", json={"decision": "confirm"}, headers={"X-CSRF-Token": "csrf-v"})
    assert r21.status_code == 429


def test_in_memory_limiter_prunes_stale_ip_buckets():
    lim = InMemoryRateLimiter(max_requests=5, window_seconds=1)
    stale_ts = time.time() - 10
    for i in range(1005):
        lim._records[f"10.0.{i // 256}.{i % 256}"] = [stale_ts]

    class DummyReq:
        headers = {"x-forwarded-for": "203.0.113.1"}
        client = None

    lim.check(DummyReq())  # type: ignore[arg-type]
    assert len(lim._records) == 1
    assert "203.0.113.1" in lim._records


def test_security_helpers_sanitization_and_ssrf():
    assert sanitize_log_value("hello\r\nFAKE LOG\x00", max_len=30) == "hello FAKE LOG"
    assert mask_pii_email("alice.smith@acme.com") == "a***@acme.com"

    assert validate_safe_external_url("https://verify.acme.com/offers/1") == "https://verify.acme.com/offers/1"
    for bad_url in (
        "http://verify.acme.com/offers/1",
        "https://localhost/admin",
        "https://127.0.0.1/secret",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal",
        "https://service.internal/hook",
    ):
        with pytest.raises(ValueError):
            validate_safe_external_url(bad_url)


def test_one_time_consent_auto_revokes_after_first_view(client, db_session):
    from app.core.security import encrypt_data

    owner = User(email="ot_owner@test.com", full_name="Owner", hashed_password="h", role="candidate", is_active=True)
    grantee = User(email="ot_grantee@corp.com", full_name="Grantee", hashed_password="h", role="hr", is_active=True)
    db_session.add_all([owner, grantee])
    db_session.flush()

    offer = Offer(
        candidate_id=owner.id,
        company_name="Acme Inc.",
        job_title="Staff Engineer",
        file_sha256="sha_one_time_test",
        file_name="offer.txt",
        file_path="dummy",
        mime_type="text/plain",
        file_size_bytes=200,
        status="verified",
        extracted_json_encrypted=encrypt_data('{"company_name": "Acme Inc.", "role": "Staff Engineer", "ctc": "$190,000"}'),
    )
    db_session.add(offer)
    db_session.commit()

    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": owner.email, "role": "candidate", "uid": owner.id}))
    client.cookies.set(settings.CSRF_COOKIE_NAME, "csrf-ot")
    future = (datetime.now(UTC) + timedelta(days=7)).isoformat()
    res_grant = client.post(
        f"/api/offers/{offer.id}/consents",
        json={
            "grantee_email": grantee.email,
            "allowed_fields": ["role", "ctc"],
            "expires_at": future,
            "purpose": "Single-use background check",
            "one_time": True,
        },
        headers={"X-CSRF-Token": "csrf-ot"},
    )
    assert res_grant.status_code == 201
    assert res_grant.json()["one_time"] is True
    assert res_grant.json()["purpose"] == "Single-use background check"

    # Grantee first view succeeds
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": grantee.email, "role": "hr", "uid": grantee.id}))
    first_view = client.get(f"/api/shared/{offer.id}")
    assert first_view.status_code == 200
    assert first_view.json()["one_time"] is True
    assert first_view.json()["purpose"] == "Single-use background check"
    assert first_view.json()["fields"]["ctc"] == "$190,000"

    # Second view is denied because one-time grant was automatically consumed/revoked
    second_view = client.get(f"/api/shared/{offer.id}")
    assert second_view.status_code == 404


def test_hr_issue_official_verified_offer(client, db_session):
    comp = Company(name="Veritas Corp", domain="veritas.com", is_verified=True)
    db_session.add(comp)
    db_session.flush()

    hr = User(
        email="hr@veritas.com",
        full_name="Veritas HR",
        hashed_password="h",
        role=UserRole.HR.value,
        company_id=comp.id,
        is_active=True,
    )
    cand = User(
        email="alex.target@example.com",
        full_name="Alex Target",
        hashed_password="h",
        role=UserRole.CANDIDATE.value,
        is_active=True,
    )
    db_session.add_all([hr, cand])
    db_session.commit()

    offer_bytes = (
        b"Veritas Corp Official Offer\n"
        b"Role: Principal Security Architect\n"
        b"Annual CTC: $210,000\n"
        b"Joining Date: 2027-02-01\n"
        b"HR Email: hr@veritas.com\n"
    )

    # Candidate cannot issue official HR offers
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": cand.email, "role": "candidate", "uid": cand.id}))
    client.cookies.set(settings.CSRF_COOKIE_NAME, "csrf-hr")
    forbid = client.post(
        "/api/hr/offers",
        data={"candidate_email": cand.email},
        files={"file": ("offer.txt", offer_bytes, "text/plain")},
        headers={"X-CSRF-Token": "csrf-hr"},
    )
    assert forbid.status_code == 403

    # HR issues pre-verified offer for candidate
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": hr.email, "role": "hr", "uid": hr.id}))
    res = client.post(
        "/api/hr/offers",
        data={"candidate_email": cand.email, "note": "Issued via Veritas HRMS"},
        files={"file": ("veritas_offer.txt", offer_bytes, "text/plain")},
        headers={"X-CSRF-Token": "csrf-hr"},
    )
    assert res.status_code == 201
    data = res.json()
    assert data["status"] == "verified"
    assert data["candidate_id"] == cand.id
    assert data["company_name"] == "Veritas Corp"

    # Candidate can verify its HMAC stamp and inspect encrypted compensation
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": cand.email, "role": "candidate", "uid": cand.id}))
    verif = client.get(f"/api/offers/{data['id']}/verification")
    assert verif.status_code == 200
    assert verif.json()["stamp_valid"] is True

    audit = db_session.query(AuditLog).filter(
        AuditLog.action == AuditAction.OFFER_ISSUED_BY_HR.value,
        AuditLog.resource_id == str(data["id"]),
    ).first()
    assert audit is not None


def test_builtin_magic_rejects_active_payloads_without_libmagic(monkeypatch):
    real_import = builtins.__import__

    def no_magic(name, *args, **kwargs):
        if name == "magic":
            raise ImportError("no libmagic")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(extraction, "_LIBMAGIC_WARNED", True)
    monkeypatch.setattr(builtins, "__import__", no_magic)

    for payload in (
        b"<html><script>alert(1)</script></html>",
        b"<svg onload=alert(1)></svg>",
        b"#!/bin/bash\nrm -rf /\n",
        b"MZ\x90\x00\x03\x00\x00\x00",
    ):
        with pytest.raises(HTTPException) as exc:
            extraction.validate_file_magic_bytes(payload, "sneaky.txt")
        assert exc.value.status_code == 415
