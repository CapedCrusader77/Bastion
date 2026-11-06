"""Scanner factory -- the seam between Person 1 and Person 2.

OWNERSHIP
    Person 1 (Security Scanner):  UploadedFile validation lives in
        app/services/uploads.py (shared plumbing), and the *detection engine*
        (Checkov/Trivy) runs behind ``SCANNER_MODE=http``. Person 1 provides the
        HTTP service that speaks the contract below.

    Person 2 (AI Analysis + Dashboard):  owns this interface, the mock stand-in,
        and everything downstream of the findings list (explanations, fixes,
        storage, stats, reports, UI).

CONTRACT (frozen, see app/schemas/finding.py :: ScannerFinding)
    file_name, line_start, line_end,
    severity in {CRITICAL, HIGH, MEDIUM, LOW, INFO},
    rule_id, title, resource, code_snippet,
    file_type in {"terraform", "kubernetes"}

The mock implementation is a demo stand-in ONLY. It replaces no real scanner and
must not be presented as detection work.
"""

from __future__ import annotations

from functools import lru_cache

from app.core.config import settings
from app.core.logging import get_logger
from app.services.scanner.base import BaseScanner, UploadedFile
from app.services.scanner.http import HttpScanner
from app.services.scanner.mock import MockScanner

logger = get_logger(__name__)

__all__ = ["BaseScanner", "UploadedFile", "MockScanner", "HttpScanner", "get_scanner"]


@lru_cache
def _build(scanner_mode: str) -> BaseScanner:
    if scanner_mode == "http":
        logger.info("scanner_initialised", extra={"fields": {"mode": "http"}})
        return HttpScanner()
    logger.info("scanner_initialised", extra={"fields": {"mode": "mock"}})
    return MockScanner()


def get_scanner() -> BaseScanner:
    """Return the scanner selected by ``SCANNER_MODE`` (cached per mode)."""
    return _build(settings.SCANNER_MODE)
