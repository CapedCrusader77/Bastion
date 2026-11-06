"""Application error types and FastAPI exception handlers.

Every failure leaves the API as a stable JSON envelope::

    {"error": {"code": "...", "message": "...", "details": {...}}, "request_id": "..."}

Internal details (stack traces, DB messages) are logged server-side only.
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import get_logger, request_id_ctx

logger = get_logger(__name__)


class AppError(Exception):
    """Base class for expected, client-facing errors."""

    status_code: int = status.HTTP_500_INTERNAL_SERVER_ERROR
    code: str = "INTERNAL_ERROR"

    def __init__(
        self,
        message: str,
        *,
        details: dict[str, Any] | None = None,
        status_code: int | None = None,
        code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}
        if status_code is not None:
            self.status_code = status_code
        if code is not None:
            self.code = code


class ValidationAppError(AppError):
    status_code = status.HTTP_400_BAD_REQUEST
    code = "VALIDATION_ERROR"


class UploadTooLargeError(AppError):
    status_code = status.HTTP_413_CONTENT_TOO_LARGE
    code = "UPLOAD_TOO_LARGE"


class NotFoundError(AppError):
    status_code = status.HTTP_404_NOT_FOUND
    code = "NOT_FOUND"


class ScannerError(AppError):
    status_code = status.HTTP_502_BAD_GATEWAY
    code = "SCANNER_FAILED"


class ReportError(AppError):
    status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
    code = "REPORT_FAILED"


def _envelope(code: str, message: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "error": {"code": code, "message": message, "details": details or {}},
        "request_id": request_id_ctx.get(),
    }


def register_exception_handlers(app: FastAPI) -> None:
    """Attach all handlers; call once during app creation."""

    @app.exception_handler(AppError)
    async def _app_error_handler(_: Request, exc: AppError) -> JSONResponse:
        if exc.status_code >= 500:
            logger.error("app_error", extra={"fields": {"code": exc.code, "message": exc.message}})
        else:
            logger.warning("app_error", extra={"fields": {"code": exc.code, "message": exc.message}})
        return JSONResponse(
            status_code=exc.status_code, content=_envelope(exc.code, exc.message, exc.details)
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Pydantic errors can contain non-JSON-serialisable objects; stringify them.
        details = {
            "fields": [
                {"loc": ".".join(str(part) for part in err.get("loc", [])), "msg": err.get("msg", "")}
                for err in exc.errors()
            ]
        }
        logger.warning("request_validation_error", extra={"fields": details})
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content=_envelope("VALIDATION_ERROR", "Request validation failed", details),
        )

    @app.exception_handler(OperationalError)
    @app.exception_handler(InterfaceError)
    @app.exception_handler(DBAPIError)
    async def _database_handler(_: Request, exc: Exception) -> JSONResponse:
        # A database outage is an infrastructure problem, not a client error, and the
        # driver message can contain credentials/hostnames: log it, answer 503 only.
        logger.error(
            "database_unavailable",
            extra={"fields": {"error_type": exc.__class__.__name__}},
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=_envelope(
                "DATABASE_UNAVAILABLE",
                "The database is not reachable. Start PostgreSQL and run 'alembic upgrade head'.",
                {"error_type": exc.__class__.__name__},
            ),
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_handler(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED", 413: "UPLOAD_TOO_LARGE"}.get(
            exc.status_code, "HTTP_ERROR"
        )
        return JSONResponse(
            status_code=exc.status_code,
            content=_envelope(code, str(exc.detail)),
        )

    @app.exception_handler(Exception)
    async def _unhandled_handler(_: Request, exc: Exception) -> JSONResponse:
        # Log the real reason, return a generic message: never leak internals.
        logger.exception("unhandled_exception", exc_info=exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content=_envelope("INTERNAL_ERROR", "An unexpected server error occurred."),
        )
