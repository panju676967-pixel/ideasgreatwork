import base64
import os
import re
import secrets
from pathlib import Path

import pytest
from fastapi import Request

from app.core.config import Settings
from app.core.init_db import init_db_and_seed
from app.core.limiter import demo_rate_limiter, get_client_ip
from app.models.models import (
    BlacklistEntry,
    Company,
    ConsentGrant,
    Offer,
    User,
    Verification,
)


def test_idempotent_seed_execution(db_session):
    """Verify that running init_db_and_seed multiple times is safe and creates all sample data."""
    # First execution
    init_db_and_seed(db_session)

    # Second execution (idempotent)
    init_db_and_seed(db_session)

    # 1. Demo users for all 4 roles exist
    candidate = db_session.query(User).filter(User.email == "candidate.user@example.com").first()
    hr = db_session.query(User).filter(User.email == "hr@acme.com").first()
    company_admin = db_session.query(User).filter(User.email == "company_admin@acme.com").first()
    admin = db_session.query(User).filter(User.email == "platform.admin@example.com").first()

    assert candidate is not None and candidate.role == "candidate"
    assert hr is not None and hr.role == "hr"
    assert company_admin is not None and company_admin.role == "company_admin"
    assert admin is not None and admin.role == "admin"

    # 2. Demo company exists
    company = db_session.query(Company).filter(Company.domain == "acme.com").first()
    assert company is not None and company.name == "Acme Technologies Inc."
    assert hr.company_id == company.id

    # 3. One VERIFIED offer with consent grant to demo HR
    verified_offer = db_session.query(Offer).filter(
        Offer.file_name == "Acme_Principal_Architect_Offer.pdf"
    ).first()
    assert verified_offer is not None
    assert verified_offer.status == "verified"
    assert verified_offer.trust_score >= 90.0
    assert verified_offer.verdict == "Likely Genuine"

    ver = db_session.query(Verification).filter(Verification.offer_id == verified_offer.id).first()
    assert ver is not None and ver.status == "authentic"
    assert ver.hmac_stamp is not None

    grant = db_session.query(ConsentGrant).filter(
        ConsentGrant.offer_id == verified_offer.id,
        ConsentGrant.grantee_email == "hr@acme.com",
    ).first()
    assert grant is not None
    assert grant.status == "granted"

    # 4. One FLAGGED "Likely Fake" offer with visible signals
    fake_offer = db_session.query(Offer).filter(
        Offer.file_name == "Apex_Global_Scam_Offer.txt"
    ).first()
    assert fake_offer is not None
    assert fake_offer.status == "flagged"
    assert fake_offer.verdict == "Likely Fake"
    assert fake_offer.trust_score <= 35.0
    assert "payment_request" in fake_offer.analysis_json

    # 5. One PENDING offer in the HR queue
    pending_offer = db_session.query(Offer).filter(
        Offer.file_name == "Acme_Senior_Backend_Offer.pdf"
    ).first()
    assert pending_offer is not None
    assert pending_offer.status == "pending"
    assert pending_offer.company_id == company.id

    # 6. One ACTIVE evidence-backed blacklist entry
    bl_entry = db_session.query(BlacklistEntry).filter(
        BlacklistEntry.identifier == "scam-careers-recruitment.com"
    ).first()
    assert bl_entry is not None
    assert bl_entry.is_active is True
    assert bl_entry.status == "active"
    assert bl_entry.evidence_count >= 1


def test_demo_rate_limiter_generous_threshold(client, db_session):
    """Verify demo endpoints use a generous limit (60/min) rather than strict login limit (5/min)."""
    init_db_and_seed(db_session)
    demo_rate_limiter.reset()

    # Fire 10 rapid demo logins — should all succeed without 429
    for i in range(10):
        res = client.post("/api/auth/demo/candidate")
        assert res.status_code == 200

    demo_rate_limiter.reset()


def test_production_secrets_validation_fails_fast():
    """Verify that in production mode, missing secrets fail fast with descriptive ValueError."""
    jwt_secret = secrets.token_hex(32)
    verification_secret = secrets.token_hex(32)
    encryption_key = base64.urlsafe_b64encode(os.urandom(32)).decode()

    # Missing JWT_SECRET
    with pytest.raises(ValueError, match="JWT_SECRET"):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            JWT_SECRET="",
            ENCRYPTION_KEY=encryption_key,
            VERIFICATION_SECRET=verification_secret,
        )

    # Missing ENCRYPTION_KEY
    with pytest.raises(ValueError, match="ENCRYPTION_KEY"):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            JWT_SECRET=jwt_secret,
            ENCRYPTION_KEY="",
            VERIFICATION_SECRET=verification_secret,
        )

    # Missing VERIFICATION_SECRET (formerly an insecure built-in default)
    with pytest.raises(ValueError, match="VERIFICATION_SECRET"):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            JWT_SECRET=jwt_secret,
            ENCRYPTION_KEY=encryption_key,
            VERIFICATION_SECRET="",
        )

    # Clean startup without GEMINI_API_KEY
    valid_prod = Settings(
        _env_file=None,
        ENVIRONMENT="production",
        JWT_SECRET=jwt_secret,
        ENCRYPTION_KEY=encryption_key,
        VERIFICATION_SECRET=verification_secret,
        GEMINI_API_KEY="",  # Optional
    )
    assert valid_prod.ENVIRONMENT == "production"
    assert valid_prod.GEMINI_API_KEY == ""


def test_client_ip_forwarded_header_resolution():
    """Verify get_client_ip resolves the leftmost forwarded IP behind reverse proxies."""
    scope = {
        "type": "http",
        "headers": [(b"x-forwarded-for", b"203.0.113.195, 10.0.0.1")],
        "client": ("10.0.0.1", 5000),
    }
    req = Request(scope)
    resolved_ip = get_client_ip(req)
    assert resolved_ip == "203.0.113.195"


def test_cookies_secure_in_production(client, db_session, monkeypatch):
    """Verify cookies have Secure flag when ENVIRONMENT is production."""
    init_db_and_seed(db_session)
    from app.core.config import settings
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")

    res = client.post("/api/auth/demo/candidate")
    assert res.status_code == 200

    cookie_headers = res.headers.get_list("set-cookie")
    for cookie in cookie_headers:
        assert "secure" in cookie.lower()


def test_dockerfile_and_render_config_compliance():
    """Verify Dockerfile and render.yaml match free tier requirements."""
    dockerfile_path = Path("Dockerfile")
    render_yaml_path = Path("render.yaml")
    dockerignore_path = Path(".dockerignore")

    assert dockerfile_path.exists()
    assert render_yaml_path.exists()
    assert dockerignore_path.exists()

    df_content = dockerfile_path.read_text(encoding="utf-8")
    assert "python:3.11-slim" in df_content
    assert "appuser" in df_content
    assert "USER appuser" in df_content
    assert "--proxy-headers" in df_content
    assert '--forwarded-allow-ips="*"' in df_content or "--forwarded-allow-ips" in df_content

    ry_content = render_yaml_path.read_text(encoding="utf-8")
    assert "runtime: docker" in ry_content
    assert "plan: free" in ry_content
    assert "healthCheckPath: /health" in ry_content
    assert "sync: false" in ry_content
    # Every required secret must be declared as a Render env var that is NOT stored in the file
    for secret_name in ("JWT_SECRET", "ENCRYPTION_KEY", "VERIFICATION_SECRET"):
        assert f"- key: {secret_name}\n        sync: false" in ry_content
    # Removed legacy secrets must not come back
    assert "SECRET_KEY" not in ry_content
    assert "FERNET_KEY" not in ry_content
    assert "DEMO_MODE" in ry_content
    assert "ENVIRONMENT" in ry_content

    # Runtime image installs only runtime requirements; no unused system libraries
    assert "requirements.txt" in df_content
    assert "requirements-dev" not in df_content
    assert "libmagic" not in df_content
    # OCR for image offers needs the Tesseract program (and English data) in the image
    # (exact package names: "tesseract-ocr-eng" alone must not satisfy the "tesseract-ocr" check)
    assert re.search(r"^\s*tesseract-ocr\s*\\?$", df_content, re.MULTILINE)
    assert re.search(r"^\s*tesseract-ocr-eng\s*\\?$", df_content, re.MULTILINE)
    assert "--no-install-recommends" in df_content
    assert "rm -rf /var/lib/apt/lists/*" in df_content

    runtime_reqs = Path("requirements.txt").read_text(encoding="utf-8")
    dev_reqs = Path("requirements-dev.txt").read_text(encoding="utf-8").splitlines()
    for dev_only in ("pytest", "pytest-cov", "pytest-asyncio", "ruff", "mypy", "bandit", "pip-audit"):
        assert f"\n{dev_only}=" not in "\n" + runtime_reqs
    assert "python-magic" in runtime_reqs
    assert "pillow==" in runtime_reqs
    assert "httpx==" in runtime_reqs  # runtime dependency of google-genai; stays in requirements.txt
    assert dev_reqs[0] == "-r requirements.txt"
    dev_text = "\n".join(dev_reqs)
    for tool in ("pytest==", "pytest-cov==", "pytest-asyncio==", "ruff==", "mypy==", "bandit==", "pip-audit=="):
        assert tool in dev_text

    di_content = dockerignore_path.read_text(encoding="utf-8")
    assert ".env" in di_content
    assert "*.db" in di_content
    assert "uploads/" in di_content
