import datetime
from datetime import timedelta

import pytest
from fastapi import Depends

from app.core.config import settings
from app.core.constants import AuditAction, UserRole
from app.core.deps import require_role
from app.core.limiter import login_rate_limiter
from app.core.security import create_access_token, hash_password
from app.main import app
from app.models.models import AuditLog, Company, User


# Add test routes to verify require_role via HTTP
@app.get("/api/test/admin-only", include_in_schema=False)
def endpoint_admin_route(user: User = Depends(require_role(UserRole.ADMIN))):
    return {"status": "ok", "user": user.email, "role": user.role}


@app.get("/api/test/candidate-only", include_in_schema=False)
def endpoint_candidate_route(user: User = Depends(require_role(UserRole.CANDIDATE))):
    return {"status": "ok", "user": user.email, "role": user.role}


@app.get("/api/test/hr-or-admin", include_in_schema=False)
def endpoint_multi_role_route(user: User = Depends(require_role(UserRole.HR, UserRole.COMPANY_ADMIN))):
    return {"status": "ok", "user": user.email, "role": user.role}


@pytest.fixture(autouse=True)
def reset_limiter_and_demo():
    """Reset the IP rate limiter and ensure DEMO_MODE is true before each test."""
    login_rate_limiter.reset()
    settings.DEMO_MODE = True
    yield
    login_rate_limiter.reset()
    settings.DEMO_MODE = True


@pytest.fixture
def test_company(db_session):
    company = Company(
        name="Acme Corp",
        domain="acme.com",
        is_verified=True,
    )
    db_session.add(company)
    db_session.commit()
    db_session.refresh(company)
    return company


# -------------------------------------------------------------
# 1. Registration Tests
# -------------------------------------------------------------

def test_register_candidate_success(client, db_session):
    payload = {
        "email": "jane.candidate@example.com",
        "full_name": "Jane Candidate",
        "password": "SecurePassword123",
        "role": "candidate",
    }
    response = client.post("/api/auth/register", json=payload)
    assert response.status_code == 201
    data = response.json()
    assert data["email"] == payload["email"]
    assert data["role"] == "candidate"
    assert "password" not in data
    assert "hashed_password" not in data

    # Verify audit log
    audit = db_session.query(AuditLog).filter(
        AuditLog.action == AuditAction.USER_REGISTER.value,
        AuditLog.actor_id == data["id"],
    ).first()
    assert audit is not None


def test_register_duplicate_email_rejected(client):
    payload = {
        "email": "dup@example.com",
        "full_name": "Duplicate User",
        "password": "SecurePassword123",
        "role": "candidate",
    }
    res1 = client.post("/api/auth/register", json=payload)
    assert res1.status_code == 201

    res2 = client.post("/api/auth/register", json=payload)
    assert res2.status_code == 400
    assert "already exists" in res2.json()["detail"]


def test_register_weak_password_rejected(client):
    # Less than 10 characters
    res1 = client.post("/api/auth/register", json={
        "email": "weak1@example.com",
        "full_name": "Weak Pass",
        "password": "Short1",
        "role": "candidate",
    })
    assert res1.status_code == 422

    # No digits
    res2 = client.post("/api/auth/register", json={
        "email": "weak2@example.com",
        "full_name": "No Digits",
        "password": "OnlyLettersHere",
        "role": "candidate",
    })
    assert res2.status_code == 422

    # No letters
    res3 = client.post("/api/auth/register", json={
        "email": "weak3@example.com",
        "full_name": "No Letters",
        "password": "1234567890123",
        "role": "candidate",
    })
    assert res3.status_code == 422


def test_register_bad_email_format(client):
    res = client.post("/api/auth/register", json={
        "email": "not-an-email",
        "full_name": "Bad Email",
        "password": "SecurePassword123",
        "role": "candidate",
    })
    assert res.status_code == 422


def test_register_hr_domain_mismatch_rejected(client, test_company):
    # Trying to register as HR with non-matching email domain
    res = client.post("/api/auth/register", json={
        "email": "hr@fraudulent-domain.com",
        "full_name": "Impostor HR",
        "password": "SecurePassword123",
        "role": "hr",
        "company_id": test_company.id,
    })
    assert res.status_code == 422
    assert "does not match company domain" in res.json()["detail"]


def test_register_hr_domain_success(client, test_company):
    # Registering as HR with matching email domain
    res = client.post("/api/auth/register", json={
        "email": "recruiter@acme.com",
        "full_name": "Legit Recruiter",
        "password": "SecurePassword123",
        "role": "hr",
        "company_id": test_company.id,
    })
    assert res.status_code == 201
    assert res.json()["role"] == "hr"
    assert res.json()["company_id"] == test_company.id


def test_register_admin_self_registration_blocked(client):
    res = client.post("/api/auth/register", json={
        "email": "admin_hacker@example.com",
        "full_name": "Fake Admin",
        "password": "SecurePassword123",
        "role": "admin",
    })
    assert res.status_code == 422
    assert "Admin role cannot be self-registered" in res.json()["detail"]


# -------------------------------------------------------------
# 2. Login, Lockout, and Brute Force Tests
# -------------------------------------------------------------

def test_login_success_and_cookie_issuance(client, db_session):
    password = "SecurePassword123"
    user = User(
        email="login_user@example.com",
        full_name="Login User",
        hashed_password=hash_password(password),
        role="candidate",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    res = client.post("/api/auth/login", json={
        "email": "login_user@example.com",
        "password": password,
    })
    assert res.status_code == 200
    data = res.json()
    assert data["message"] == "Login successful"
    assert "csrf_token" in data
    assert data["user"]["email"] == "login_user@example.com"

    # Verify cookies
    assert settings.ACCESS_TOKEN_COOKIE_NAME in res.cookies
    assert settings.CSRF_COOKIE_NAME in res.cookies

    # Verify audit log
    audit = db_session.query(AuditLog).filter(
        AuditLog.action == AuditAction.USER_LOGIN.value,
        AuditLog.actor_id == user.id,
    ).first()
    assert audit is not None


def test_login_wrong_password_and_unknown_user_same_error(client, db_session):
    user = User(
        email="real_user@example.com",
        full_name="Real User",
        hashed_password=hash_password("RealPassword123"),
        role="candidate",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    # 1. Wrong password
    res1 = client.post("/api/auth/login", json={
        "email": "real_user@example.com",
        "password": "WrongPassword123",
    })
    assert res1.status_code == 401
    assert res1.json()["detail"] == "Invalid credentials"

    # 2. Unknown user
    res2 = client.post("/api/auth/login", json={
        "email": "nonexistent@example.com",
        "password": "AnyPassword123",
    })
    assert res2.status_code == 401
    assert res2.json()["detail"] == "Invalid credentials"


def test_login_lockout_after_5_failures_and_expiry(client, db_session):
    password = "CorrectPassword123"
    user = User(
        email="lockout_victim@example.com",
        full_name="Lockout Victim",
        hashed_password=hash_password(password),
        role="candidate",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    # 4 failed attempts from varying simulated IPs to avoid hitting IP rate limiter
    for i in range(4):
        res = client.post(
            "/api/auth/login",
            json={"email": "lockout_victim@example.com", "password": "BadPassword123"},
            headers={"x-forwarded-for": f"192.168.1.{i+1}"},
        )
        login_rate_limiter.reset()
        assert res.status_code == 401
        assert res.json()["detail"] == "Invalid credentials"

    db_session.refresh(user)
    assert user.failed_login_attempts == 4
    assert user.locked_until is None

    # 5th failed attempt triggers lockout
    res5 = client.post(
        "/api/auth/login",
        json={"email": "lockout_victim@example.com", "password": "BadPassword123"},
        headers={"x-forwarded-for": "192.168.1.10"},
    )
    login_rate_limiter.reset()
    assert res5.status_code == 401
    assert res5.json()["detail"] == "Invalid credentials"

    db_session.refresh(user)
    assert user.failed_login_attempts >= 5
    assert user.locked_until is not None

    # Verify audit lockout row
    lockout_audit = db_session.query(AuditLog).filter(
        AuditLog.action == AuditAction.USER_LOCKED_OUT.value,
        AuditLog.actor_id == user.id,
    ).first()
    assert lockout_audit is not None

    # Attempt with CORRECT password while locked still returns "Invalid credentials"
    res_locked = client.post(
        "/api/auth/login",
        json={"email": "lockout_victim@example.com", "password": password},
        headers={"x-forwarded-for": "192.168.1.20"},
    )
    login_rate_limiter.reset()
    assert res_locked.status_code == 401
    assert res_locked.json()["detail"] == "Invalid credentials"

    # Simulate lockout expiry (fast forward locked_until to past)
    user.locked_until = datetime.datetime.now(datetime.UTC) - timedelta(seconds=10)
    db_session.commit()

    # Now login with correct password succeeds!
    res_after_expiry = client.post(
        "/api/auth/login",
        json={"email": "lockout_victim@example.com", "password": password},
        headers={"x-forwarded-for": "192.168.1.30"},
    )
    assert res_after_expiry.status_code == 200
    db_session.refresh(user)
    assert user.failed_login_attempts == 0
    assert user.locked_until is None


def test_login_rate_limiter_5_per_minute(client):
    # Send 5 attempts quickly
    for _ in range(5):
        res = client.post("/api/auth/login", json={
            "email": "random@example.com",
            "password": "SomePassword123",
        })
        assert res.status_code == 401

    # 6th attempt must be rejected with 429
    res6 = client.post("/api/auth/login", json={
        "email": "random@example.com",
        "password": "SomePassword123",
    })
    assert res6.status_code == 429
    assert "Too many login attempts" in res6.json()["detail"]


# -------------------------------------------------------------
# 3. /me Endpoint, Cookies, and Token Validation
# -------------------------------------------------------------

def test_me_without_cookie_rejected(client):
    res = client.get("/api/auth/me")
    assert res.status_code == 401
    assert "Not authenticated" in res.json()["detail"]


def test_me_with_valid_cookie(client, db_session):
    user = User(
        email="cookie_me@example.com",
        full_name="Cookie Me",
        hashed_password=hash_password("Password123"),
        role="candidate",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    token = create_access_token({"sub": user.email, "role": user.role, "uid": user.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)

    res = client.get("/api/auth/me")
    assert res.status_code == 200
    assert res.json()["email"] == user.email


def test_me_tampered_token_rejected(client):
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, "inval.id.token")
    res = client.get("/api/auth/me")
    assert res.status_code == 401
    assert "Invalid or expired" in res.json()["detail"]


def test_me_expired_token_rejected(client, db_session):
    user = User(
        email="expired_token@example.com",
        full_name="Expired User",
        hashed_password=hash_password("Password123"),
        role="candidate",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    expired_token = create_access_token(
        {"sub": user.email, "role": user.role, "uid": user.id},
        expires_delta=timedelta(seconds=-10),
    )
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, expired_token)

    res = client.get("/api/auth/me")
    assert res.status_code == 401
    assert "Invalid or expired" in res.json()["detail"]


# -------------------------------------------------------------
# 4. CSRF Protection Tests
# -------------------------------------------------------------

def test_csrf_missing_token_rejected(client, db_session):
    # Log in to get session cookie
    user = User(
        email="csrf_test@example.com",
        full_name="CSRF Test",
        hashed_password=hash_password("Password123"),
        role="candidate",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    token = create_access_token({"sub": user.email, "role": user.role, "uid": user.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)

    # Calling POST /api/auth/logout without CSRF cookie/header
    res = client.post("/api/auth/logout")
    assert res.status_code == 403
    assert "CSRF token missing" in res.json()["detail"]


def test_csrf_wrong_token_rejected(client, db_session):
    user = User(
        email="csrf_wrong@example.com",
        full_name="CSRF Wrong",
        hashed_password=hash_password("Password123"),
        role="candidate",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    token = create_access_token({"sub": user.email, "role": user.role, "uid": user.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, "real-cookie-token")

    # Header with differing token
    res = client.post(
        "/api/auth/logout",
        headers={"X-CSRF-Token": "tampered-header-token"},
    )
    assert res.status_code == 403
    assert "CSRF token invalid" in res.json()["detail"]


def test_csrf_valid_double_submit_succeeds(client, db_session):
    user = User(
        email="csrf_success@example.com",
        full_name="CSRF Success",
        hashed_password=hash_password("Password123"),
        role="candidate",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()

    token = create_access_token({"sub": user.email, "role": user.role, "uid": user.id})
    csrf_val = "valid-double-submit-token-12345"

    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)
    client.cookies.set(settings.CSRF_COOKIE_NAME, csrf_val)

    res = client.post(
        "/api/auth/logout",
        headers={"X-CSRF-Token": csrf_val},
    )
    assert res.status_code == 200
    assert "Successfully logged out" in res.json()["message"]


# -------------------------------------------------------------
# 5. Role-Based Access Control (require_role) Tests
# -------------------------------------------------------------

def test_require_role_unauthenticated_returns_401(client):
    client.cookies.clear()
    res = client.get("/api/test/admin-only")
    assert res.status_code == 401
    assert "Not authenticated" in res.json()["detail"]


def test_require_role_wrong_role_returns_403(client, db_session):
    candidate = User(
        email="candidate_role@example.com",
        full_name="Candidate User",
        hashed_password=hash_password("Pass123"),
        role="candidate",
        is_active=True,
    )
    db_session.add(candidate)
    db_session.commit()

    token = create_access_token({"sub": candidate.email, "role": candidate.role, "uid": candidate.id})
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, token)

    # Candidate attempting admin route
    res = client.get("/api/test/admin-only")
    assert res.status_code == 403
    assert "Forbidden" in res.json()["detail"]


def test_require_role_success_per_role(client, db_session):
    # 1. Admin
    admin = User(
        email="admin_role@example.com",
        full_name="Admin User",
        hashed_password=hash_password("Pass123"),
        role="admin",
        is_active=True,
    )
    # 2. Candidate
    cand = User(
        email="cand_role2@example.com",
        full_name="Cand User",
        hashed_password=hash_password("Pass123"),
        role="candidate",
        is_active=True,
    )
    # 3. HR
    hr = User(
        email="hr_role@example.com",
        full_name="HR User",
        hashed_password=hash_password("Pass123"),
        role="hr",
        is_active=True,
    )
    db_session.add_all([admin, cand, hr])
    db_session.commit()

    # Admin access admin route
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": admin.email, "role": "admin"}))
    assert client.get("/api/test/admin-only").status_code == 200

    # Candidate access candidate route
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": cand.email, "role": "candidate"}))
    assert client.get("/api/test/candidate-only").status_code == 200

    # HR access multi-role (hr or company_admin) route
    client.cookies.set(settings.ACCESS_TOKEN_COOKIE_NAME, create_access_token({"sub": hr.email, "role": "hr"}))
    assert client.get("/api/test/hr-or-admin").status_code == 200


# -------------------------------------------------------------
# 6. Demo Login Tests
# -------------------------------------------------------------

def test_demo_login_works_when_enabled(client, db_session):
    # Seed a demo hr user
    hr = User(
        email="hr@acme.com",
        full_name="Elena Rostova",
        hashed_password=hash_password("KzEx!74oBoVgtqhd"),
        role="hr",
        is_active=True,
    )
    db_session.add(hr)
    db_session.commit()

    settings.DEMO_MODE = True
    res = client.post("/api/auth/demo/hr")
    assert res.status_code == 200
    data = res.json()
    assert data["user"]["role"] == "hr"
    assert "csrf_token" in data
    assert settings.ACCESS_TOKEN_COOKIE_NAME in res.cookies

    # Verify audit log
    audit = db_session.query(AuditLog).filter(
        AuditLog.action == AuditAction.USER_DEMO_LOGIN.value,
        AuditLog.actor_id == hr.id,
    ).first()
    assert audit is not None


def test_demo_login_returns_404_when_disabled(client):
    settings.DEMO_MODE = False
    res = client.post("/api/auth/demo/candidate")
    assert res.status_code == 404
    assert "Quick access is disabled" in res.json()["detail"]


def test_demo_login_unknown_role_returns_404(client):
    settings.DEMO_MODE = True
    res = client.post("/api/auth/demo/nonexistent_role")
    assert res.status_code == 404
