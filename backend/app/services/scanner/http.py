"""HTTP scanner implementation (drop-in for the teammate's real scanner).

Contract: ``POST {SCANNER_API_URL}`` as ``multipart/form-data`` with repeated
``files`` parts. The response must be a JSON array (or ``{"findings": [...]}``)
of objects matching ``ScannerFinding``.
"""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Any

import httpx

from app.core.config import settings
from app.core.errors import ScannerError
from app.core.logging import get_logger
from app.schemas.finding import ScannerFinding
from app.services.scanner.base import BaseScanner, UploadedFile, fallback_used
from app.services.scanner.checkov import CheckovScanner
from app.services.scanner.mock import MockScanner

logger = get_logger(__name__)


def _adapt(item: Any, originals: dict[str, UploadedFile]) -> Any:
    """Translate one finding from the scanner service into the contract's terms.

    Missing required fields are left missing, so validation still rejects them.
    """
    if not isinstance(item, dict):
        return item
    adapted = dict(item)
    source = originals.get(adapted.get("file_name"))
    if source is not None:
        adapted["file_name"] = source.name
    # Checkov reports no severity when run offline; the service sends UNKNOWN.
    if str(adapted.get("severity", "")).upper() == "UNKNOWN":
        adapted["severity"] = CheckovScanner._resolve_severity(str(adapted.get("rule_id")), None)
    start, end = adapted.get("line_start"), adapted.get("line_end")
    if source is not None and not adapted.get("code_snippet"):
        if isinstance(start, int) and isinstance(end, int):
            adapted["code_snippet"] = CheckovScanner._extract_code_snippet(
                source.content.splitlines(), start, end
            )
    return adapted


class HttpScanner(BaseScanner):
    """Talks to a remote scanner service."""

    mode = "http"

    def __init__(
        self,
        url: str | None = None,
        token: str | None = None,
        timeout: float | None = None,
    ) -> None:
        # ``None`` means "use the configured value"; an explicitly empty string is a
        # programming error and fails fast instead of silently hitting the default.
        self.url = settings.resolved_scanner_url if url is None else url
        self.token = settings.SCANNER_API_TOKEN if token is None else token
        self.timeout = settings.SCANNER_TIMEOUT_SECONDS if timeout is None else timeout
        if not (self.url or "").strip():
            raise ScannerError(
                "SCANNER_MODE=http but neither SCANNER_API_URL nor bound SCANNER_SERVICE_URL is configured.",
                code="SCANNER_MISCONFIGURED",
            )

    async def _scan(self, files: list[UploadedFile]) -> list[ScannerFinding]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        # The service rewrites characters such as spaces in file names, and findings
        # for unrecognised names are discarded. Send plain names and map them back.
        originals = {
            f"upload-{index}{PurePosixPath(file.name).suffix.lower()}": file
            for index, file in enumerate(files)
        }
        payload = [
            ("files", (name, file.content.encode("utf-8"), "text/plain"))
            for name, file in originals.items()
        ]

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.post(self.url or "", files=payload, headers=headers)
        except httpx.HTTPError as exc:  # network layer problems
            logger.warning(
                "scanner_http_transport_error, falling back to heuristic scanner",
                extra={"fields": {"error": str(exc)}},
            )
            return await self._fallback(files)

        if response.status_code >= 400:
            logger.warning(
                "scanner_http_error, falling back to heuristic scanner",
                extra={"fields": {"status": response.status_code, "body": response.text[:500]}},
            )
            return await self._fallback(files)

        try:
            body: Any = response.json()
        except ValueError as exc:
            raise ScannerError("Scanner service returned invalid JSON.") from exc

        raw_findings = body.get("findings") if isinstance(body, dict) else body
        if not isinstance(raw_findings, list):
            raise ScannerError("Scanner response did not contain a findings array.")

        parsed: list[ScannerFinding] = []
        for index, item in enumerate(raw_findings):
            try:
                parsed.append(ScannerFinding.model_validate(_adapt(item, originals)))
            except Exception as exc:  # noqa: BLE001 - reported as a contract violation
                raise ScannerError(
                    "Scanner returned a finding that does not match the contract.",
                    details={"index": index},
                ) from exc
        return parsed

    async def _fallback(self, files: list[UploadedFile]) -> list[ScannerFinding]:
        """Use the built-in heuristics, and record that this happened."""
        fallback_used.set(True)
        return await MockScanner()._scan(files)
