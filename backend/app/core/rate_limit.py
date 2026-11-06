"""Small in-process rate limiter for the write endpoint.

Scans are expensive (scanner call + one LLM request per finding), so the upload
endpoint is limited per client. The implementation is a fixed-window counter kept
in memory: enough for a single-process local/self-hosted deployment, and it never
becomes a correctness problem if multiple workers each keep their own window.
"""

from __future__ import annotations

import time
from collections import deque

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import JSONResponse, Response

from app.core.logging import get_logger, request_id_ctx

logger = get_logger(__name__)


class SlidingWindowLimiter:
    """Allow at most ``limit`` hits per ``window_seconds`` for each key."""

    def __init__(self, limit: int, window_seconds: float) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str, now: float | None = None) -> tuple[bool, float]:
        """Return ``(allowed, retry_after_seconds)``."""
        if self.limit <= 0:
            return True, 0.0

        current = now if now is not None else time.monotonic()
        cutoff = current - self.window_seconds
        bucket = self._hits.setdefault(key, deque())

        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= self.limit:
            retry_after = max(0.0, self.window_seconds - (current - bucket[0]))
            return False, retry_after

        bucket.append(current)
        return True, 0.0

    def reset(self) -> None:
        self._hits.clear()


class ScanRateLimitMiddleware(BaseHTTPMiddleware):
    """Rate-limit the expensive write endpoints: ``POST /api/scans`` and ``POST /api/chat``.

    Each endpoint gets its own sliding window so a chatty assistant session
    cannot consume the scan upload budget (and vice versa).
    """

    def __init__(  # type: ignore[no-untyped-def]
        self,
        app,
        *,
        limit: int,
        window_seconds: float,
        chat_limit: int | None = None,
        chat_window_seconds: float = 60.0,
    ) -> None:
        super().__init__(app)
        self.limiter = SlidingWindowLimiter(limit, window_seconds)
        self.chat_limiter = SlidingWindowLimiter(
            limit if chat_limit is None else chat_limit, chat_window_seconds
        )

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        path = request.url.path.rstrip("/")
        is_scan = request.method == "POST" and path.endswith("/api/scans")
        is_chat = request.method == "POST" and path.endswith("/api/chat")
        if is_scan or is_chat:
            limiter = self.limiter if is_scan else self.chat_limiter
            busy_message = (
                "Too many scans in a short time. Wait a moment and try again."
                if is_scan
                else "Too many AI messages in a short time. Wait a moment and try again."
            )
            # Behind a proxy the client IP arrives in X-Forwarded-For; the left-most
            # entry is the closest thing to the real client for rate limiting.
            forwarded = request.headers.get("x-forwarded-for", "")
            client_key = forwarded.split(",")[0].strip() or (
                request.client.host if request.client else "unknown"
            )

            allowed, retry_after = limiter.allow(client_key)
            if not allowed:
                logger.warning("rate_limit_exceeded", extra={"fields": {"client": client_key}})
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(int(retry_after) + 1)},
                    content={
                        "error": {
                            "code": "RATE_LIMITED",
                            "message": busy_message,
                            "details": {"retry_after_seconds": int(retry_after) + 1},
                        },
                        "request_id": request_id_ctx.get(),
                    },
                )

        return await call_next(request)
