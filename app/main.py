"""FastAPI application entry point for Infrastructure-as-Code Security Reviewer."""

import logging
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from app.api.routes import router, scan_infrastructure_file
from app.models.response import ScanResponse
from app.config import get_settings
from app.core.exceptions import (
    FileValidationError,
    IaCReviewerException,
    ScanNotFoundError,
    ScanTimeoutError,
    ScannerExecutionError,
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("iac_reviewer")

settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Production-grade Infrastructure-as-Code Security Reviewer Backend (Person 1). "
        "Performs static analysis and vulnerability scanning of Terraform and Kubernetes "
        "configurations using Checkov, returning normalized findings for AI-powered remediation."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
)

# Configure CORS so Person 2's React UI can seamlessly communicate with this API
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include the API router
app.include_router(router)
app.add_api_route("/scan", scan_infrastructure_file, methods=["POST"], response_model=ScanResponse, include_in_schema=False)


# Global Exception Handlers
@app.exception_handler(FileValidationError)
async def handle_file_validation_error(request: Request, exc: FileValidationError) -> JSONResponse:
    """Format file validation errors cleanly."""
    return JSONResponse(
        status_code=status.HTTP_400_BAD_REQUEST,
        content={"error": "FileValidationError", "detail": exc.message, "errors": exc.errors},
    )


@app.exception_handler(ScanNotFoundError)
async def handle_scan_not_found(request: Request, exc: ScanNotFoundError) -> JSONResponse:
    """Handle 404 for missing scan IDs."""
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"error": "ScanNotFoundError", "detail": exc.message},
    )


@app.exception_handler(ScanTimeoutError)
async def handle_scan_timeout(request: Request, exc: ScanTimeoutError) -> JSONResponse:
    """Handle 504 on scanner subprocess timeouts."""
    return JSONResponse(
        status_code=status.HTTP_504_GATEWAY_TIMEOUT,
        content={"error": "ScanTimeoutError", "detail": exc.message},
    )


@app.exception_handler(ScannerExecutionError)
async def handle_scanner_error(request: Request, exc: ScannerExecutionError) -> JSONResponse:
    """Handle scanner failures without returning process output or server paths."""
    logger.error("Scanner execution failed.")
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"error": "ScannerExecutionError", "detail": "Scanner execution failed."},
    )


@app.get("/", include_in_schema=False)
async def root():
    """Root redirect / information endpoint."""
    return {
        "service": settings.app_name,
        "version": settings.app_version,
        "docs": "/docs",
        "health": "/api/health",
        "scan_endpoint": "/api/scan",
    }

