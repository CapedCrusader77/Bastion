"""``/api/scans`` endpoints: create, list, read, delete, report."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, Header, Query, Request, Response, UploadFile
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.errors import UploadTooLargeError
from app.core.logging import get_logger
from app.db import get_db
from app.schemas.finding import FindingOut
from app.schemas.scan import ScanDetail, ScanListResponse, ScanSummary
from app.services.reports import render_report
from app.services.scans import delete_scan, get_scan_or_404, list_scans, run_scan
from app.services.uploads import validate_upload_batch

logger = get_logger(__name__)
router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", response_model=ScanDetail, status_code=201, summary="Upload files and scan them")
async def create_scan(
    request: Request,
    files: list[UploadFile] = File(..., description="One or more .tf / .yaml / .yml files"),
    label: str | None = Form(default=None, max_length=200),
    x_api_key: str | None = Header(default=None, alias="x-api-key"),
    db: Session = Depends(get_db),
) -> ScanDetail:
    """Validate the upload, run the scanner, enrich with AI and persist the result."""
    # Cheap guard before reading anything into memory.
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit():
        if int(content_length) > settings.MAX_REQUEST_BYTES:
            raise UploadTooLargeError(
                f"Upload exceeds the maximum request size of {settings.MAX_REQUEST_BYTES} bytes."
            )
    if len(files) > settings.MAX_FILES_PER_SCAN:
        raise UploadTooLargeError(
            f"Too many files: {len(files)}. The limit is {settings.MAX_FILES_PER_SCAN} per scan."
        )

    payload: list[tuple[str | None, bytes]] = []
    total_bytes = 0
    for upload in files:
        # Read at most one byte past the per-file limit so an oversized file is
        # detected without buffering it entirely.
        content = await upload.read(settings.MAX_FILE_SIZE_BYTES + 1)
        total_bytes += len(content)
        if total_bytes > settings.MAX_REQUEST_BYTES:
            # Enforced while reading, so a request cannot exhaust memory by hiding
            # many medium files behind a friendly Content-Length header.
            raise UploadTooLargeError(
                f"Upload exceeds the maximum request size of {settings.MAX_REQUEST_BYTES} bytes."
            )
        payload.append((upload.filename, content))

    validated = validate_upload_batch(payload, total_bytes=total_bytes)
    scan = await run_scan(db, validated, label=label, api_key=x_api_key)

    detail = ScanDetail.model_validate(
        {
            **ScanSummary.model_validate(scan).model_dump(),
            "findings": scan.findings,
            "files": scan.finding_files,
        }
    )
    return detail


@router.get("", response_model=ScanListResponse, summary="Paginated scan history")
def read_scans(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=settings.DEFAULT_PAGE_SIZE, ge=1, le=settings.MAX_PAGE_SIZE),
    db: Session = Depends(get_db),
) -> ScanListResponse:
    scans, total = list_scans(db, page=page, page_size=page_size)
    pages = max(1, (total + page_size - 1) // page_size)
    return ScanListResponse(
        items=[ScanSummary.model_validate(scan) for scan in scans],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get("/{scan_id}", response_model=ScanDetail, summary="One scan with all findings")
def read_scan(scan_id: int, db: Session = Depends(get_db)) -> ScanDetail:
    scan = get_scan_or_404(db, scan_id)
    return ScanDetail.model_validate(
        {
            **ScanSummary.model_validate(scan).model_dump(),
            "findings": scan.findings,
            "files": scan.finding_files,
        }
    )


@router.delete("/{scan_id}", status_code=204, summary="Delete a scan")
def remove_scan(scan_id: int, db: Session = Depends(get_db)) -> Response:
    delete_scan(db, scan_id)
    return Response(status_code=204)


@router.get("/{scan_id}/report", summary="Download the scan report")
def download_report(
    scan_id: int,
    format: str = Query(default="pdf", description="pdf | md | json"),
    db: Session = Depends(get_db),
) -> Response:
    scan = get_scan_or_404(db, scan_id)
    payload, extension, media_type = render_report(scan, format)

    # File name is fully server-generated: no user input can steer the path.
    filename = f"scan-{scan.id}-report.{extension}"
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
    }
    return Response(content=payload, media_type=media_type, headers=headers)


@router.get("/{scan_id}/findings", summary="Findings only (lightweight)")
def read_findings(scan_id: int, db: Session = Depends(get_db)) -> JSONResponse:
    scan = get_scan_or_404(db, scan_id)
    findings = [FindingOut.model_validate(finding).model_dump(mode="json") for finding in scan.findings]
    return JSONResponse(content={"scan_id": scan.id, "findings": findings})
