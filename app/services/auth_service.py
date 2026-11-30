from datetime import UTC, datetime, timedelta

from fastapi import HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.config import settings
from app.core.constants import (
    LOCKOUT_DURATION_MINUTES,
    LOCKOUT_MAX_FAILED_ATTEMPTS,
    AuditAction,
    UserRole,
)
from app.core.deps import extract_request_token
from app.core.limiter import demo_rate_limiter, login_rate_limiter, register_rate_limiter
from app.core.security import (
    create_access_token,
    decode_access_token,
    generate_csrf_token,
    hash_password,
    needs_rehash,
    verify_password,
)
from app.models.models import Company, RevokedToken, User
from app.schemas.user import LoginRequest, RegisterRequest


def register_user(db: Session, req: RegisterRequest, request: Request) -> User:
    """Register a new user following role and company domain restrictions."""
    register_rate_limiter.check(request)
    # 1. Admin role cannot be self-registered
    if req.role == UserRole.ADMIN:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Admin role cannot be self-registered.",
        )

    # 2. HR & Company Admin domain check
    company_id: int | None = None
    if req.role in (UserRole.HR, UserRole.COMPANY_ADMIN):
        if not req.company_id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="A registered company must be specified for HR and Company Admin roles.",
            )
        company = db.query(Company).filter(Company.id == req.company_id).first()
        if not company:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Referenced company does not exist.",
            )
        if not company.domain:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Specified company does not have a registered domain.",
            )

        email_domain = req.email.split("@")[-1].lower()
        if email_domain != company.domain.lower():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Email domain '@{email_domain}' does not match company domain '@{company.domain}'.",
            )
        company_id = company.id

    # 3. Check duplicate email
    existing_user = db.query(User).filter(User.email == req.email).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An account with this email address already exists.",
        )

    # 4. Create and persist user
    user = User(
        email=req.email,
        full_name=req.full_name,
        hashed_password=hash_password(req.password),
        role=req.role.value,
        company_id=company_id,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    # 5. Audit log
    record_audit_log(
        db=db,
        action=AuditAction.USER_REGISTER.value,
        resource_type="user",
        resource_id=str(user.id),
        actor_id=user.id,
        payload={"role": user.role, "email": user.email},
        request=request,
    )

    return user


def set_auth_cookies(response: Response, user: User) -> str:
    """Set secure httpOnly session JWT and client-accessible CSRF cookies."""
    access_token = create_access_token({
        "sub": user.email,
        "role": user.role,
        "uid": user.id,
    })
    csrf_token = generate_csrf_token()

    is_secure = (settings.ENVIRONMENT.lower() == "production")

    response.set_cookie(
        key=settings.ACCESS_TOKEN_COOKIE_NAME,
        value=access_token,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        httponly=True,
        samesite="strict",
        secure=is_secure,
        path="/",
    )

    response.set_cookie(
        key=settings.CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        httponly=False,  # Accessible to JavaScript for X-CSRF-Token header
        samesite="strict",
        secure=is_secure,
        path="/",
    )

    return csrf_token


def clear_auth_cookies(response: Response) -> None:
    """Clear session and CSRF cookies on logout."""
    is_secure = (settings.ENVIRONMENT.lower() == "production")
    response.delete_cookie(
        key=settings.ACCESS_TOKEN_COOKIE_NAME,
        path="/",
        samesite="strict",
        secure=is_secure,
    )
    response.delete_cookie(
        key=settings.CSRF_COOKIE_NAME,
        path="/",
        samesite="strict",
        secure=is_secure,
    )


def revoke_access_token(db: Session, request: Request, actor_id: int) -> bool:
    """Persist the current JWT's jti in RevokedToken so replay before expiry is rejected."""
    token = extract_request_token(request)
    if not token:
        return False
    payload = decode_access_token(token)
    if not payload or not payload.get("jti"):
        return False

    jti = str(payload["jti"])
    exp_raw = payload.get("exp")
    if isinstance(exp_raw, (int, float)):
        expires_at = datetime.fromtimestamp(exp_raw, tz=UTC)
    else:
        expires_at = datetime.now(UTC) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    existing = db.query(RevokedToken.id).filter(RevokedToken.jti == jti).first()
    if existing is None:
        db.add(RevokedToken(jti=jti, expires_at=expires_at))
        db.commit()
        record_audit_log(
            db=db,
            action=AuditAction.TOKEN_REVOKED.value,
            resource_type="auth",
            resource_id=str(actor_id),
            actor_id=actor_id,
            payload={"jti": jti},
            request=request,
        )
    return True


def authenticate_user(
    db: Session,
    req: LoginRequest,
    request: Request,
    response: Response,
) -> tuple[User, str]:
    """Authenticate user with rate limiting, lockout tracking, and cookie issuance."""
    # 1. Rate limit check (5 requests/minute per IP)
    login_rate_limiter.check(request)

    now = datetime.now(UTC)
    user = db.query(User).filter(User.email == req.email).first()

    # Generic credential error message
    GENERIC_ERROR = "Invalid credentials"

    # If user exists, check lockout
    if user and user.locked_until:
        locked_until = user.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=UTC)

        if locked_until > now:
            # Still locked
            record_audit_log(
                db=db,
                action=AuditAction.USER_LOGIN_FAILED.value,
                resource_type="auth",
                resource_id=str(user.id),
                actor_id=user.id,
                payload={"reason": "account_locked"},
                request=request,
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=GENERIC_ERROR,
            )
        else:
            # Lockout expired; reset counters
            user.failed_login_attempts = 0
            user.locked_until = None
            db.commit()

    # If user not found
    if not user:
        record_audit_log(
            db=db,
            action=AuditAction.USER_LOGIN_FAILED.value,
            resource_type="auth",
            resource_id=None,
            actor_id=None,
            payload={"reason": "user_not_found"},
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_ERROR,
        )

    # Check password
    if not verify_password(req.password, user.hashed_password):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= LOCKOUT_MAX_FAILED_ATTEMPTS:
            user.locked_until = now + timedelta(minutes=LOCKOUT_DURATION_MINUTES)
            record_audit_log(
                db=db,
                action=AuditAction.USER_LOCKED_OUT.value,
                resource_type="user",
                resource_id=str(user.id),
                actor_id=user.id,
                payload={
                    "failed_attempts": user.failed_login_attempts,
                    "locked_for_minutes": LOCKOUT_DURATION_MINUTES,
                },
                request=request,
            )
        else:
            record_audit_log(
                db=db,
                action=AuditAction.USER_LOGIN_FAILED.value,
                resource_type="auth",
                resource_id=str(user.id),
                actor_id=user.id,
                payload={"reason": "wrong_password", "attempt": user.failed_login_attempts},
                request=request,
            )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_ERROR,
        )

    # Check active status
    if not user.is_active:
        record_audit_log(
            db=db,
            action=AuditAction.USER_LOGIN_FAILED.value,
            resource_type="auth",
            resource_id=str(user.id),
            actor_id=user.id,
            payload={"reason": "inactive_account"},
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=GENERIC_ERROR,
        )

    # Successful login: reset failed attempts
    user.failed_login_attempts = 0
    user.locked_until = None
    if needs_rehash(user.hashed_password):
        user.hashed_password = hash_password(req.password)
    db.commit()

    # Issue cookies and log
    csrf_token = set_auth_cookies(response, user)
    record_audit_log(
        db=db,
        action=AuditAction.USER_LOGIN.value,
        resource_type="auth",
        resource_id=str(user.id),
        actor_id=user.id,
        payload={"method": "password"},
        request=request,
    )

    return user, csrf_token


def demo_login(
    db: Session,
    role_str: str,
    request: Request,
    response: Response,
) -> tuple[User, str]:
    """Authenticate as seeded demo user for the specified role."""
    if not settings.DEMO_MODE:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Quick access is disabled.",
        )

    # Generous demo rate limiter (60/min) so reviewers clicking demo buttons are never locked out
    demo_rate_limiter.check(request)

    valid_roles = {r.value for r in UserRole}
    if role_str not in valid_roles:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Invalid quick-access role '{role_str}'.",
        )

    # Known seeded demo email map
    demo_emails = {
        UserRole.CANDIDATE.value: "candidate.user@example.com",
        UserRole.HR.value: "hr@acme.com",
        UserRole.COMPANY_ADMIN.value: "company_admin@acme.com",
        UserRole.ADMIN.value: "platform.admin@example.com",
    }
    target_email = demo_emails.get(role_str)

    user = db.query(User).filter(User.email == target_email).first()
    if not user:
        # Fallback query by role
        user = db.query(User).filter(User.role == role_str).first()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Quick-access user for role '{role_str}' was not found. Please run the seed script.",
        )

    csrf_token = set_auth_cookies(response, user)

    record_audit_log(
        db=db,
        action=AuditAction.USER_DEMO_LOGIN.value,
        resource_type="auth",
        resource_id=str(user.id),
        actor_id=user.id,
        payload={"demo_role": role_str},
        request=request,
    )

    return user, csrf_token
