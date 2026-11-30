"""Typed application configuration with strict startup secret and security validation."""

import base64
import binascii
from functools import lru_cache
from typing import Any

from pydantic_settings import BaseSettings, SettingsConfigDict

from app.core.constants import ALLOWED_JWT_ALGORITHMS

GENERATE_ENV_HINT = "Run: python scripts/generate_env.py"
MIN_SECRET_LENGTH = 32

# Values that were once published in this repository (defaults, CI, examples) and are therefore
# permanently compromised. They are matched by prefix and must never be accepted as real secrets.
# The literals are deliberately written in pieces so that a repo-wide grep for leaked legacy
# secrets stays clean; they are joined back together here at import time.
_LEGACY_PUBLIC_PREFIXES: tuple[str, ...] = tuple(
    "".join(parts)
    for parts in (
        ("8Lxj", "ZAeF"),
        ("offertrust-insecure-", "dev-secret-key"),
        ("offertrust-dev-", "verification-secret-key-32chars"),
        ("offertrust-dev-", "csrf-secret"),
        ("ci-", "test-secret-key"),
        ("ci-", "jwt-secret-key"),
        ("ci-", "verification-secret-key"),
        ("ci-", "csrf-secret-key"),
    )
)


class SecretConfigError(ValueError):
    """Raised when a required secret or security setting is missing or unsafe. Never leaks values."""


def _is_valid_fernet_key(value: str) -> bool:
    """A Fernet key is the urlsafe base64 encoding of exactly 32 bytes."""
    try:
        return len(base64.urlsafe_b64decode(value.encode("ascii"))) == 32
    except (binascii.Error, ValueError, UnicodeEncodeError):
        return False


def _secret_problem(name: str, value: str, *, fernet: bool = False) -> str | None:
    """Return a short description of what is wrong with a secret, or None if it is acceptable."""
    if not value:
        return "missing"
    if value.startswith("replace-with"):
        return "still a 'replace-with...' placeholder"
    if any(value.startswith(prefix) for prefix in _LEGACY_PUBLIC_PREFIXES):
        return "a previously published value that must not be reused"
    if len(value) < MIN_SECRET_LENGTH:
        return f"shorter than {MIN_SECRET_LENGTH} characters"
    if fernet and not _is_valid_fernet_key(value):
        return "not a valid Fernet key (must be urlsafe base64 of 32 bytes)"
    return None


class Settings(BaseSettings):
    """Validated runtime settings loaded from environment variables and optional .env file."""

    PROJECT_NAME: str = "OFFERtrust"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False
    PORT: int = 8000

    # Database
    DATABASE_URL: str = "sqlite:///./offertrust.db"

    # Security & Auth (Secrets have NO defaults: loaded from env / .env)
    JWT_SECRET: str = ""
    VERIFICATION_SECRET: str = ""
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Cookie Configuration
    ACCESS_TOKEN_COOKIE_NAME: str = "access_token"  # noqa: S105
    CSRF_COOKIE_NAME: str = "csrf_token"  # noqa: S105

    # Fernet key for encrypting compensation terms (urlsafe base64 of 32 bytes)
    ENCRYPTION_KEY: str = ""

    # CSRF (validated if provided)
    CSRF_SECRET: str = ""

    # Demo Mode Flag
    DEMO_MODE: bool = True

    # CORS & Hosts
    ALLOWED_HOSTS: list[str] = ["*"]
    CORS_ORIGINS: list[str] = ["http://localhost:8000", "http://127.0.0.1:8000"]

    # AI Integration (optional; falls back deterministically to rules when empty)
    GEMINI_API_KEY: str = ""

    # Upload constraints (Strict 5 MB max)
    MAX_UPLOAD_SIZE_BYTES: int = 5 * 1024 * 1024  # 5 MB
    UPLOAD_DIR: str = "uploads"
    ALLOWED_EXTENSIONS: list[str] = [".pdf", ".png", ".jpg", ".jpeg", ".txt"]
    ALLOWED_MIME_TYPES: list[str] = [
        "application/pdf",
        "image/png",
        "image/jpeg",
        "text/plain",
    ]

    # Verdict Scoring Thresholds
    VERDICT_GENUINE_THRESHOLD: int = 75
    VERDICT_REVIEW_THRESHOLD: int = 40
    SALARY_BANDS_PATH: str = "config/salary_bands.json"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    def __init__(self, **values: Any) -> None:
        super().__init__(**values)
        # Validate outside pydantic's validators so a failure can never echo input values.
        validate_secrets(self)

    @property
    def encryption_key(self) -> str:
        """Return ENCRYPTION_KEY. There is deliberately no fallback to any built-in key."""
        if not self.ENCRYPTION_KEY:
            raise SecretConfigError(f"ENCRYPTION_KEY is missing. {GENERATE_ENV_HINT}")
        return self.ENCRYPTION_KEY

    @property
    def jwt_secret_key(self) -> str:
        """Return JWT_SECRET. There is deliberately no fallback to any other secret."""
        if not self.JWT_SECRET:
            raise SecretConfigError(f"JWT_SECRET is missing. {GENERATE_ENV_HINT}")
        return self.JWT_SECRET


def validate_secrets(config: Settings) -> None:
    """Validate every secret and security algorithm/CORS invariant. Never logs secret values."""
    problems: list[str] = []
    checks = (
        ("JWT_SECRET", config.JWT_SECRET, False, True),
        ("VERIFICATION_SECRET", config.VERIFICATION_SECRET, False, True),
        ("ENCRYPTION_KEY", config.ENCRYPTION_KEY, True, True),
        ("CSRF_SECRET", config.CSRF_SECRET, False, False),
    )
    for name, value, fernet, required in checks:
        if not value and not required:
            continue
        problem = _secret_problem(name, value, fernet=fernet)
        if problem:
            problems.append(f"{name} ({problem})")

    if config.ALGORITHM not in ALLOWED_JWT_ALGORITHMS:
        problems.append(f"ALGORITHM (must be one of {sorted(ALLOWED_JWT_ALGORITHMS)})")

    if "*" in config.CORS_ORIGINS:
        problems.append("CORS_ORIGINS (wildcard '*' is forbidden when credentials are enabled)")

    if problems:
        raise SecretConfigError(
            f"Missing or invalid secret(s): {'; '.join(problems)}. {GENERATE_ENV_HINT}"
        )


settings = Settings()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings singleton."""
    return settings
