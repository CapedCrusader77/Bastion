"""Failure-mode tests: a broken dependency must answer clearly, never with a stack trace."""

from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.core.errors import register_exception_handlers
from app.services.scanner import UploadedFile
from app.services.scanner.base import BaseScanner


def test_database_outage_returns_503_envelope():
    """SQLAlchemy connection errors are mapped to 503, with no driver detail leaked."""
    mini = FastAPI()
    register_exception_handlers(mini)

    @mini.get("/boom")
    def _boom() -> None:
        raise OperationalError(
            "SELECT 1",
            {},
            Exception("could not connect to server: password=hunter2 at 10.0.0.5:5432"),
        )

    with TestClient(mini, raise_server_exceptions=False) as client:
        response = client.get("/boom")

    assert response.status_code == 503
    body = response.json()
    assert body["error"]["code"] == "DATABASE_UNAVAILABLE"
    assert body["error"]["details"]["error_type"] == "OperationalError"
    # Connection strings and credentials must never reach the client.
    assert "hunter2" not in response.text
    assert "10.0.0.5" not in response.text
    assert "Traceback" not in response.text


@pytest.mark.asyncio
async def test_scanner_must_not_report_unknown_file_names():
    """A scanner cannot inject file names that were never uploaded."""

    class LyingScanner(BaseScanner):
        mode = "test"

        async def _scan(self, files: list[UploadedFile]):
            from app.models.enums import FileType, Severity
            from app.schemas.finding import ScannerFinding

            return [
                ScannerFinding(
                    file_name="../../etc/passwd",
                    line_start=1,
                    line_end=1,
                    severity=Severity.HIGH,
                    rule_id="X",
                    title="bogus",
                    resource="r",
                    code_snippet="s",
                    file_type=FileType.TERRAFORM,
                )
            ]

    findings = await LyingScanner().scan(
        [UploadedFile(name="main.tf", content="x = 1", size_bytes=5)]
    )
    assert findings == []


@pytest.mark.asyncio
async def test_ansi_codes_are_stripped_from_snippets():
    """Colour codes from CLI scanners must not reach the database or the UI."""

    class AnsiScanner(BaseScanner):
        mode = "test"

        async def _scan(self, files: list[UploadedFile]):
            from app.models.enums import FileType, Severity
            from app.schemas.finding import ScannerFinding

            return [
                ScannerFinding(
                    file_name="main.tf",
                    line_start=1,
                    line_end=1,
                    severity=Severity.LOW,
                    rule_id="CKV_TEST",
                    title="coloured",
                    resource="r",
                    code_snippet="\x1b[31mred line\x1b[0m",
                    file_type=FileType.TERRAFORM,
                )
            ]

    findings = await AnsiScanner().scan(
        [UploadedFile(name="main.tf", content="x = 1", size_bytes=5)]
    )
    assert findings[0].code_snippet == "red line"


def test_invalid_report_format_is_a_client_error_not_a_crash():
    from app.core.errors import AppError
    from app.models.scan import Scan
    from app.services.reports import render_report

    with pytest.raises(AppError) as excinfo:
        render_report(Scan(id=1, label="x"), "exe")
    assert excinfo.value.status_code == 400
