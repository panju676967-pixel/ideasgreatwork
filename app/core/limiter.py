import time
from collections import defaultdict

from fastapi import HTTPException, Request, status


def get_client_ip(request: Request) -> str:
    """Extract real client IP handling X-Forwarded-For behind reverse proxies."""
    if not request:
        return "127.0.0.1"
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        # First entry is client IP
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


class InMemoryRateLimiter:
    """Sliding-window in-memory rate limiter per IP address."""

    def __init__(self, max_requests: int = 5, window_seconds: int = 60, error_message: str = "Too many attempts. Please try again later."):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.error_message = error_message
        self._records: dict[str, list[float]] = defaultdict(list)

    def check(self, request: Request) -> None:
        """Verify client IP has not exceeded rate limit, or raise 429."""
        client_ip = get_client_ip(request)
        now = time.time()
        cutoff = now - self.window_seconds

        # Clean timestamps older than window
        timestamps = [ts for ts in self._records[client_ip] if ts > cutoff]

        if len(timestamps) >= self.max_requests:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=self.error_message,
            )

        timestamps.append(now)
        self._records[client_ip] = timestamps

    def reset(self) -> None:
        """Clear all rate limiting records (useful for testing)."""
        self._records.clear()


login_rate_limiter = InMemoryRateLimiter(
    max_requests=5,
    window_seconds=60,
    error_message="Too many login attempts. Please try again later.",
)

demo_rate_limiter = InMemoryRateLimiter(
    max_requests=60,
    window_seconds=60,
    error_message="Quick access rate limit reached. Please wait a moment before trying another sample persona.",
)

upload_rate_limiter = InMemoryRateLimiter(
    max_requests=10,
    window_seconds=60,
    error_message="Upload rate limit exceeded. Please wait a moment before uploading another offer.",
)

analysis_rate_limiter = InMemoryRateLimiter(
    max_requests=15,
    window_seconds=60,
    error_message="Analysis rate limit exceeded. Please wait a moment before re-analyzing offers.",
)
