"""FastAPI application factory."""

from __future__ import annotations

import time
import uuid

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.responses import Response

from app.core.config import settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging, get_logger, request_id_ctx
from app.core.rate_limit import ScanRateLimitMiddleware
from app.db import check_database
from app.routers import chat, scans, stats
from app.schemas.scan import HealthResponse

configure_logging(settings.LOG_LEVEL)
logger = get_logger(__name__)


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Attach a request id, log the request and add hardening headers."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:16]
        # Never trust an unvalidated header verbatim in logs.
        request_id = "".join(ch for ch in request_id if ch.isalnum() or ch in "-_")[:64] or "-"
        token = request_id_ctx.set(request_id)
        started = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            request_id_ctx.reset(token)

        duration_ms = int((time.perf_counter() - started) * 1000)
        response.headers["X-Request-ID"] = request_id
        # Security headers (the API is JSON-only, so a strict CSP is cheap here).
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
        )
        logger.info(
            "http_request",
            extra={
                "fields": {
                    "method": request.method,
                    "path": request.url.path,
                    "status": response.status_code,
                    "duration_ms": duration_ms,
                }
            },
        )
        return response


def create_app() -> FastAPI:
    """Build and configure the FastAPI application."""
    application = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description=(
            "AI-assisted security reviewer for Terraform and Kubernetes files: upload, scan, "
            "explain, fix and report."
        ),
        # Interactive docs are a development convenience; keep them off in production.
        docs_url="/docs" if settings.ENVIRONMENT != "production" else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.ENVIRONMENT != "production" else None,
        debug=False,  # never expose stack traces through the ASGI app
    )

    application.add_middleware(RequestContextMiddleware)
    application.add_middleware(
        ScanRateLimitMiddleware,
        limit=settings.RATE_LIMIT_SCANS_PER_MINUTE,
        window_seconds=60.0,
        chat_limit=settings.RATE_LIMIT_CHAT_PER_MINUTE,
        chat_window_seconds=60.0,
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=False,  # no cookie auth, so no credentialed CORS needed
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Accept", "X-Request-ID", "X-API-Key"],
        expose_headers=["Content-Disposition", "X-Request-ID"],
        max_age=600,
    )

    register_exception_handlers(application)

    application.include_router(scans.router, prefix=settings.API_PREFIX)
    application.include_router(stats.router, prefix=settings.API_PREFIX)
    application.include_router(chat.router, prefix=settings.API_PREFIX)

    @application.on_event("startup")
    def on_startup() -> None:
        """Ensure database tables exist on startup."""
        try:
            from app.models.base import Base
            from app.db import engine
            Base.metadata.create_all(bind=engine)
            logger.info("database_tables_verified")
        except Exception as exc:
            logger.warning("database_tables_init_skipped", extra={"fields": {"error": str(exc)}})

    @application.get("/health", response_model=HealthResponse, tags=["meta"])
    def health() -> HealthResponse | JSONResponse:
        db_ok = check_database()
        payload = HealthResponse(
            status="ok" if db_ok else "degraded",
            database="ok" if db_ok else "unreachable",
            scanner_mode=settings.SCANNER_MODE,
            llm=settings.llm_mode_label,
            version=settings.APP_VERSION,
        )
        if not db_ok:
            return JSONResponse(status_code=503, content=payload.model_dump())
        return payload

    @application.get("/", tags=["meta"])
    def root() -> dict[str, str]:
        return {
            "name": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "docs": "/docs",
            "health": "/health",
        }

    logger.info(
        "app_created",
        extra={
            "fields": {
                "scanner_mode": settings.SCANNER_MODE,
                "llm": settings.llm_mode_label,
                "cors_origins": settings.cors_origins,
                "environment": settings.ENVIRONMENT,
            }
        },
    )
    return application


app = create_app()
