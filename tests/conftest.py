import base64
import os
import secrets
import tempfile
from pathlib import Path

# Required secrets are generated randomly for every test run, BEFORE any app import.
# setdefault keeps any values already provided by the environment (e.g. CI).
os.environ.setdefault("JWT_SECRET", secrets.token_hex(32))
os.environ.setdefault("VERIFICATION_SECRET", secrets.token_hex(32))
os.environ.setdefault("CSRF_SECRET", secrets.token_hex(32))
os.environ.setdefault("ENCRYPTION_KEY", base64.urlsafe_b64encode(os.urandom(32)).decode())
# Random keys per run must never meet a database written by an earlier run: use a throwaway DB file.
os.environ.setdefault("DATABASE_URL", f"sqlite:///{Path(tempfile.mkdtemp(prefix='offertrust_tests_')) / 'test.db'}")
os.environ.setdefault("UPLOAD_DIR", tempfile.mkdtemp(prefix="offertrust_uploads_"))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.core.database import Base, get_db  # noqa: E402
from app.core.limiter import (  # noqa: E402
    analysis_rate_limiter,
    demo_rate_limiter,
    login_rate_limiter,
    register_rate_limiter,
    upload_rate_limiter,
    verify_rate_limiter,
)
from app.main import app  # noqa: E402

# Test SQLite in-memory database
TEST_DATABASE_URL = "sqlite:///:memory:"

test_engine = create_engine(
    TEST_DATABASE_URL,
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


@pytest.fixture(scope="session", autouse=True)
def setup_test_db():
    Base.metadata.create_all(bind=test_engine)
    yield
    Base.metadata.drop_all(bind=test_engine)


@pytest.fixture(autouse=True)
def reset_all_rate_limiters():
    limiters = (
        login_rate_limiter,
        register_rate_limiter,
        demo_rate_limiter,
        upload_rate_limiter,
        analysis_rate_limiter,
        verify_rate_limiter,
    )
    for lim in limiters:
        lim.reset()
    yield
    for lim in limiters:
        lim.reset()


@pytest.fixture
def db_session():
    connection = test_engine.connect()
    transaction = connection.begin()
    session = TestingSessionLocal(bind=connection)

    yield session

    session.close()
    transaction.rollback()
    connection.close()


@pytest.fixture
def client(db_session):
    def override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
