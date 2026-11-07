"""HTTP scanner implementation (drop-in for the teammate's real scanner).

Contract: ``POST {SCANNER_API_URL}`` as ``multipart/form-data`` with repeated
``files`` parts. The response must be a JSON array (or ``{"findings": [...]}``)
of objects matching ``ScannerFinding``.
"""

from __future__ import annotations

from typing import Any

import httpx

from app.core.config import settings
from app.core.errors import ScannerError
from app.core.logging import get_logger
from app.schemas.finding import ScannerFinding
from app.services.scanner.base import BaseScanner, UploadedFile

logger = get_logger(__name__)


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

        payload = [
            ("files", (file.name, file.content.encode("utf-8"), "text/plain")) for file in files
        ]

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.post(self.url or "", files=payload, headers=headers)
        except httpx.HTTPError as exc:  # network layer problems
            logger.warning(
                "scanner_http_transport_error, falling back to heuristic scanner",
                extra={"fields": {"error": str(exc)}},
            )
            from app.services.scanner.mock import MockScanner
            return await MockScanner()._scan(files)

        if response.status_code >= 400:
            logger.warning(
                "scanner_http_error, falling back to heuristic scanner",
                extra={"fields": {"status": response.status_code, "body": response.text[:500]}},
            )
            from app.services.scanner.mock import MockScanner
            return await MockScanner()._scan(files)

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
                parsed.append(ScannerFinding.model_validate(item))
            except Exception as exc:  # noqa: BLE001 - reported as a contract violation
                raise ScannerError(
                    "Scanner returned a finding that does not match the contract.",
                    details={"index": index},
                ) from exc
        return parsed
