"""FastAPI authentication and role-based access control (RBAC) dependencies."""

from collections.abc import Callable

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.constants import UserRole
from app.core.database import get_db
from app.core.security import decode_access_token
from app.models.models import RevokedToken, User


def extract_request_token(request: Request) -> str | None:
    """Extract session JWT from HttpOnly cookie or Bearer Authorization header."""
    token = request.cookies.get(settings.ACCESS_TOKEN_COOKIE_NAME)
    if not token:
        auth_header = request.headers.get("Authorization")
        if auth_header and auth_header.startswith("Bearer "):
            token = auth_header.split(" ", 1)[1].strip()
    return token or None


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    """
    Validate the authenticated user's JWT (signature, expiry, revocation, and active status).
    Raises HTTP 401 on any authentication failure.
    """
    token = extract_request_token(request)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )

    payload = decode_access_token(token)
    if not payload or "sub" not in payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session token",
        )

    jti = payload.get("jti")
    if jti:
        revoked = db.query(RevokedToken.id).filter(RevokedToken.jti == jti).first()
        if revoked is not None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session token has been revoked",
            )

    user = db.query(User).filter(User.email == payload["sub"]).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive",
        )

    return user


def require_role(*roles: UserRole | str) -> Callable[[User], User]:
    """
    RBAC dependency factory ensuring the authenticated user holds one of the permitted roles.
    Returns 401 if unauthenticated and 403 if the user's role lacks permission.
    """
    allowed_roles = [r.value if isinstance(r, UserRole) else r for r in roles]

    def role_dependency(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: role '{current_user.role}' lacks required permissions",
            )
        return current_user

    return role_dependency
