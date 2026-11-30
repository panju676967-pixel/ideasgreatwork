import datetime
import secrets
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet

from app.core.config import settings

# Initialize Argon2 Password Hasher with strong default parameters
_pwd_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MB
    parallelism=4,
    hash_len=32,
    salt_len=16
)

# Fernet helper for field-level encryption (e.g. compensation figures)
def get_fernet() -> Fernet:
    key = settings.encryption_key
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
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return _pwd_hasher.verify(hashed_password, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(hashed_password: str) -> bool:
    """Check if the password hash needs to be upgraded."""
    return _pwd_hasher.check_needs_rehash(hashed_password)


def create_access_token(
    data: dict[str, Any],
    expires_delta: datetime.timedelta | None = None
) -> str:
    """Create a signed JWT access token using settings.jwt_secret_key."""
    to_encode = data.copy()
    now = datetime.datetime.now(datetime.UTC)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + datetime.timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire, "iat": now})
    return jwt.encode(to_encode, settings.jwt_secret_key, algorithm=settings.ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any] | None:
    """Decode and validate a JWT access token."""
    try:
        payload = jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.ALGORITHM])
        return payload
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
