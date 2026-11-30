from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.core.audit import record_audit_log
from app.core.constants import AuditAction
from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.models import User
from app.schemas.user import (
    AuthResponse,
    LoginRequest,
    MessageResponse,
    RegisterRequest,
    UserRead,
)
from app.services.auth_service import (
    authenticate_user,
    clear_auth_cookies,
    demo_login,
    register_user,
    revoke_access_token,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
def register(
    req: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> UserRead:
    user = register_user(db, req, request)
    return UserRead.model_validate(user)


@router.post(
    "/login",
    response_model=AuthResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate with email and password",
)
def login(
    req: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthResponse:
    user, csrf_token = authenticate_user(db, req, request, response)
    return AuthResponse(
        message="Login successful",
        user=UserRead.model_validate(user),
        csrf_token=csrf_token,
    )


@router.post(
    "/logout",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    summary="Log out and invalidate session cookies",
)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> MessageResponse:
    revoked = revoke_access_token(db, request, current_user.id)
    clear_auth_cookies(response)
    record_audit_log(
        db=db,
        action=AuditAction.USER_LOGOUT.value,
        resource_type="auth",
        resource_id=str(current_user.id),
        actor_id=current_user.id,
        payload={"action": "logout", "token_revoked": revoked},
        request=request,
    )
    return MessageResponse(message="Successfully logged out")


@router.get(
    "/me",
    response_model=UserRead,
    status_code=status.HTTP_200_OK,
    summary="Get current authenticated user profile",
)
def get_me(
    current_user: User = Depends(get_current_user),
) -> UserRead:
    return UserRead.model_validate(current_user)


@router.post(
    "/demo/{role}",
    response_model=AuthResponse,
    status_code=status.HTTP_200_OK,
    summary="Log in as seeded sample user (Development only)",
)
def demo_auth(
    role: str,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthResponse:
    user, csrf_token = demo_login(db, role.lower(), request, response)
    return AuthResponse(
        message=f"Signed in as sample {role}",
        user=UserRead.model_validate(user),
        csrf_token=csrf_token,
    )
