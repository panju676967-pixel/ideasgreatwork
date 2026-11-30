"""Cryptographic helpers for passwords, JWTs, Fernet encryption, log sanitization, and SSRF URL checks."""

import datetime
import ipaddress
import re
import secrets
import uuid
from typing import Any
from urllib.parse import urlparse

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet

from app.core.config import settings
from app.core.constants import ALLOWED_JWT_ALGORITHMS

# Initialize Argon2id Password Hasher with strong cost parameters
_pwd_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MB
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


def get_fernet() -> Fernet:
    """Build a Fernet instance from the configured ENCRYPTION_KEY."""
    key: str | bytes = settings.encryption_key
    if isinstance(key, str):
        key = key.encode("utf-8")
    return Fernet(key)


def validate_password_strength(password: str) -> None:
    """
    Enforce password policy:
    - Minimum 10 characters
    - At least one letter
    - At least one digit
    """
    if len(password) < 10:
        raise ValueError("Password must be at least 10 characters long.")
    if not any(c.isalpha() for c in password):
        raise ValueError("Password must contain at least one letter.")
    if not any(c.isdigit() for c in password):
        raise ValueError("Password must contain at least one digit.")


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _pwd_hasher.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash in constant time."""
    try:
        return bool(_pwd_hasher.verify(hashed_password, plain_password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(hashed_password: str) -> bool:
    """Check if the password hash needs to be upgraded."""
    return bool(_pwd_hasher.check_needs_rehash(hashed_password))


def create_access_token(
    data: dict[str, Any],
    expires_delta: datetime.timedelta | None = None,
) -> str:
    """Create a signed JWT access token with unique jti for revocation support."""
    if settings.ALGORITHM not in ALLOWED_JWT_ALGORITHMS:
        raise ValueError(f"Unsupported JWT algorithm: {settings.ALGORITHM}")
    to_encode = data.copy()
    now = datetime.datetime.now(datetime.UTC)
    expire = now + expires_delta if expires_delta else now + datetime.timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire, "iat": now, "jti": uuid.uuid4().hex})
    return str(jwt.encode(to_encode, settings.jwt_secret_key, algorithm=settings.ALGORITHM))


def decode_access_token(token: str) -> dict[str, Any] | None:
    """Decode and validate a JWT access token using a pinned symmetric algorithm."""
    if settings.ALGORITHM not in ALLOWED_JWT_ALGORITHMS:
        return None
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.ALGORITHM],
            options={"require": ["exp", "sub"]},
        )
        return dict(payload)
    except jwt.PyJWTError:
        return None


def generate_csrf_token() -> str:
    """Generate a high-entropy, cryptographically secure CSRF token."""
    return secrets.token_urlsafe(32)


def encrypt_data(plain_text: str | bytes) -> str:
    """Encrypt sensitive string or bytes using Fernet symmetric encryption."""
    if isinstance(plain_text, str):
        plain_text = plain_text.encode("utf-8")
    return get_fernet().encrypt(plain_text).decode("utf-8")


def decrypt_data(cipher_text: str) -> str:
    """Decrypt a Fernet cipher string back into plaintext."""
    return get_fernet().decrypt(cipher_text.encode("utf-8")).decode("utf-8")


def sanitize_log_value(value: Any, max_len: int = 200) -> str:
    """Strip CR/LF/control chars to prevent log injection and cap output length."""
    text = str(value or "")
    cleaned = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", text).strip()
    return cleaned[:max_len]


def mask_pii_email(email: str) -> str:
    """Mask local part of an email address before writing to logs."""
    cleaned = sanitize_log_value(email, max_len=255)
    if "@" not in cleaned:
        return "***"
    local, domain = cleaned.split("@", 1)
    prefix = local[0] if local else "*"
    return f"{prefix}***@{domain}"


_BLOCKED_HOSTNAMES = frozenset({"localhost", "localhost.localdomain", "metadata.google.internal"})


def validate_safe_external_url(url: str) -> str:
    """
    Validate an external HTTPS URL and block loopback, private, link-local,
    and cloud-metadata targets to prevent SSRF.
    """
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        raise ValueError("Only HTTPS URLs are permitted.")
    if not parsed.hostname:
        raise ValueError("URL must contain a valid hostname.")

    host = parsed.hostname.lower().rstrip(".")
    if host in _BLOCKED_HOSTNAMES or host.endswith((".local", ".internal")):
        raise ValueError("Internal or local hostnames are not permitted.")

    try:
        ip_obj = ipaddress.ip_address(host)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError("Private, loopback, or reserved IP addresses are not permitted.")
    except ValueError as exc:
        # Non-IP domain names fail ip_address() parsing; re-raise only explicit SSRF policy errors
        if "not permitted" in str(exc):
            raise

    return url.strip()
