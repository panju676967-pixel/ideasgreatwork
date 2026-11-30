"""Double-submit cookie CSRF middleware protecting state-changing browser requests."""

import hmac
from collections.abc import Awaitable, Callable

from fastapi import Request, Response, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import settings

SAFE_METHODS: set[str] = {"GET", "HEAD", "OPTIONS"}

EXEMPT_PREFIXES: tuple[str, ...] = (
    "/api/auth/login",
    "/api/auth/register",
    "/api/auth/demo",
    "/health",
    "/docs",
    "/openapi.json",
    "/redoc",
    "/static",
)


class DoubleSubmitCSRFMiddleware(BaseHTTPMiddleware):
    """
    Enforce double-submit cookie CSRF protection on state-modifying requests
    (POST, PUT, PATCH, DELETE), except on pre-session auth and public docs endpoints.
    """

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        if request.method in SAFE_METHODS:
            return await call_next(request)

        path = request.url.path
        if any(path.startswith(prefix) for prefix in EXEMPT_PREFIXES):
            return await call_next(request)

        cookie_token = request.cookies.get(settings.CSRF_COOKIE_NAME)
        header_token = request.headers.get("X-CSRF-Token") or request.headers.get("x-csrf-token")

        if not cookie_token or not header_token:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "CSRF token missing"},
            )

        if not hmac.compare_digest(cookie_token, header_token):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "CSRF token invalid"},
            )

        return await call_next(request)
