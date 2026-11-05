"""FastAPI route handlers for scan execution, health, and rule queries."""

from typing import Optional
from fastapi import APIRouter, File, HTTPException, Query, UploadFile, status
from app.config import get_settings
from app.core.exceptions import (
    FileValidationError,
    ScanNotFoundError,
    ScanTimeoutError,
    ScannerExecutionError,
    UnsupportedFrameworkError,
)
from app.core.storage import scan_storage
from app.models.request import FrameworkType, ScanOptions, SeverityLevel
from app.models.response import HealthResponse, RulesResponse, ScanResponse
from app.scanner.engine import CheckovScannerEngine
from app.scanner.rules import get_rules_catalog, get_scanner_version
from app.validators.file_validator import validate_file_content

router = APIRouter(prefix="/api", tags=["IaC Security Reviewer"])
scanner_engine = CheckovScannerEngine()


@router.post(
    "/scan",
    response_model=ScanResponse,
    status_code=status.HTTP_200_OK,
    summary="Scan Infrastructure File",
    description="Upload a Terraform (.tf, .tfvars) or Kubernetes (.yaml, .yml) file for static security analysis.",
)
async def scan_infrastructure_file(
    file: UploadFile = File(..., description="Uploaded Terraform or Kubernetes configuration file"),
    framework: FrameworkType = Query(
        default=FrameworkType.AUTO,
        description="Target framework or 'auto' to infer from file extension",
    ),
    severity_threshold: Optional[SeverityLevel] = Query(
        default=None,
        description="Minimum severity level to return (CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN)",
    ),
    include_passed: bool = Query(
        default=False,
        description="Include checks that passed in the results",
    ),
) -> ScanResponse:
    """Accepts an uploaded file, validates syntax and security constraints, runs Checkov, and returns normalized findings."""
    settings = get_settings()

    # 1. Read at most the configured limit plus one byte. This rejects oversized
    # uploads without buffering an arbitrarily large request in application memory.
    try:
        content_bytes = await file.read(settings.max_upload_size_bytes + 1)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Failed to read uploaded file payload: {str(exc)}",
        )

    # 2. Validate file extension, size, UTF-8 encoding, and syntax (HCL / YAML)
    try:
        clean_name, detected_framework, decoded_content = validate_file_content(
            content_bytes=content_bytes,
            raw_filename=file.filename or "unknown_file",
            requested_framework=framework,
            settings=settings,
        )
    except FileValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=exc.message,
        )
    except UnsupportedFrameworkError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=exc.message,
        )

    # 3. Execute scanner with safety and timeout controls
    options = ScanOptions(
        framework=FrameworkType(detected_framework),
        severity_threshold=severity_threshold,
        include_passed=include_passed,
    )

    try:
        result = await scanner_engine.scan_file_content(
            content=decoded_content,
            filename=clean_name,
            framework=detected_framework,
            options=options,
        )
    except ScanTimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=str(exc),
        )
    except ScannerExecutionError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Scanner execution failed. Please retry or contact the service operator.",
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Scanning failed due to an internal error.",
        )

    # 4. Save to history repository
    scan_storage.save_scan(result)

    return result


@router.get(
    "/health",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    summary="Service Health Check",
    description="Check API status and verify scanner engine availability.",
)
async def health_check() -> HealthResponse:
    """Returns application health and Checkov scanner readiness."""
    version = get_scanner_version()
    scanner_available = bool(version)

    return HealthResponse(
        status="healthy",
        scanner_available=scanner_available,
        checkov_version=version,
        supported_frameworks=["terraform", "kubernetes"],
    )


@router.get(
    "/scan/{scan_id}",
    response_model=ScanResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve Previous Scan Result",
    description="Fetch a previously executed scan by its unique scan_id.",
)
async def get_scan_by_id(scan_id: str) -> ScanResponse:
    """Fetch stored scan results from the in-memory cache."""
    stored_result = scan_storage.get_scan(scan_id)
    if not stored_result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan result with ID '{scan_id}' not found.",
        )
    return stored_result


@router.get(
    "/rules",
    response_model=RulesResponse,
    status_code=status.HTTP_200_OK,
    summary="Scanner Capabilities & Rules Catalog",
    description="Return scanner capabilities, supported frameworks, and rule definitions.",
)
async def get_rules(
    framework: Optional[str] = Query(
        default=None,
        description="Filter rules by framework (terraform, kubernetes)",
    )
) -> RulesResponse:
    """Return scanner rules metadata and configuration."""
    return get_rules_catalog(framework_filter=framework)

