"""Client IP extraction and sliding-window in-memory rate limiters."""

import time
from collections import defaultdict

from fastapi import HTTPException, Request, status

from app.core.security import sanitize_log_value


def get_client_ip(request: Request | None) -> str:
    """Extract client IP, honoring X-Forwarded-For behind reverse proxies while sanitizing input."""
    if not request:
        return "127.0.0.1"
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return sanitize_log_value(forwarded.split(",")[0].strip(), max_len=64) or "127.0.0.1"
    if request.client and request.client.host:
        return sanitize_log_value(request.client.host, max_len=64) or "127.0.0.1"
    return "127.0.0.1"


class InMemoryRateLimiter:
    """Sliding-window in-memory rate limiter keyed by client IP address."""

    def __init__(
        self,
        max_requests: int = 5,
        window_seconds: int = 60,
        error_message: str = "Too many attempts. Please try again later.",
    ) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.error_message = error_message
        self._records: dict[str, list[float]] = defaultdict(list)

    def check(self, request: Request) -> None:
        """Verify client IP has not exceeded rate limit, or raise HTTP 429."""
        client_ip = get_client_ip(request)
        now = time.time()
        cutoff = now - self.window_seconds

        # Periodically evict stale IP buckets to bound memory usage
        if len(self._records) > 1000:
            stale_ips = [ip for ip, ts_list in self._records.items() if not ts_list or ts_list[-1] <= cutoff]
            for ip in stale_ips:
                del self._records[ip]

        timestamps = [ts for ts in self._records[client_ip] if ts > cutoff]

        if len(timestamps) >= self.max_requests:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=self.error_message,
            )

        timestamps.append(now)
        self._records[client_ip] = timestamps

    def reset(self) -> None:
        """Clear all rate limiting records (used by test fixtures)."""
        self._records.clear()


login_rate_limiter = InMemoryRateLimiter(
    max_requests=5,
    window_seconds=60,
    error_message="Too many login attempts. Please try again later.",
)

register_rate_limiter = InMemoryRateLimiter(
    max_requests=10,
    window_seconds=60,
    error_message="Too many registration attempts. Please try again later.",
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

verify_rate_limiter = InMemoryRateLimiter(
    max_requests=20,
    window_seconds=60,
    error_message="Verification rate limit exceeded. Please wait a moment before submitting more decisions.",
)
