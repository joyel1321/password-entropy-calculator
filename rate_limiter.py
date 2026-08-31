"""
Custom rate-limiting middleware.

Rule (per the assessment spec):
    - If an IP makes more than 5 requests within a 10-second window,
      that IP is blocked for 5 minutes.
    - Blocked requests get 429 Too Many Requests with a clear JSON body.

This is intentionally dependency-free: an in-memory dict keyed by
client IP holds a rolling list of recent request timestamps plus an
optional "blocked_until" timestamp. This is process-local state, so
it resets on restart and doesn't share state across multiple server
instances — acceptable for this assessment's scope, and called out
as an assumption in the README.
"""

import time
from collections import defaultdict
from threading import Lock

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

REQUEST_LIMIT = 5
WINDOW_SECONDS = 10
BLOCK_SECONDS = 5 * 60


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        # ip -> list[timestamps]
        self._requests = defaultdict(list)
        # ip -> unix timestamp until which the IP is blocked
        self._blocked_until = {}
        self._lock = Lock()

    def _client_ip(self, request: Request) -> str:
        # Respect a proxy header if present (common on Render/Railway/etc.),
        # falling back to the direct connection IP.
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return request.client.host if request.client else "unknown"

    async def dispatch(self, request: Request, call_next):
        ip = self._client_ip(request)
        now = time.time()

        with self._lock:
            blocked_until = self._blocked_until.get(ip)
            if blocked_until and now < blocked_until:
                retry_after = round(blocked_until - now, 1)
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": "Too Many Requests",
                        "message": (
                            "You have been temporarily blocked due to "
                            "excessive requests. Please try again later."
                        ),
                        "retry_after_seconds": retry_after,
                    },
                    headers={"Retry-After": str(int(retry_after) + 1)},
                )

            # Drop timestamps outside the rolling window.
            recent = [t for t in self._requests[ip] if now - t < WINDOW_SECONDS]
            recent.append(now)
            self._requests[ip] = recent

            if len(recent) > REQUEST_LIMIT:
                self._blocked_until[ip] = now + BLOCK_SECONDS
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": "Too Many Requests",
                        "message": (
                            f"Rate limit exceeded: more than {REQUEST_LIMIT} "
                            f"requests in {WINDOW_SECONDS} seconds. "
                            f"This IP is now blocked for {BLOCK_SECONDS // 60} minutes."
                        ),
                        "retry_after_seconds": BLOCK_SECONDS,
                    },
                    headers={"Retry-After": str(BLOCK_SECONDS)},
                )

        response = await call_next(request)
        return response