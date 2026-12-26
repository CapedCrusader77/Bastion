"""HTTP scanner implementation tests (the teammate's future integration point)."""

from __future__ import annotations

import httpx
import pytest

from app.core.errors import ScannerError
from app.services.scanner.base import UploadedFile, fallback_used
from app.services.scanner.http import HttpScanner

SAMPLE = UploadedFile(name="main.tf", content='resource "aws_s3_bucket" "b" {}\n', size_bytes=32)

CONTRACT_FINDING = {
    "file_name": "main.tf",
    "line_start": 1,
    "line_end": 1,
    "severity": "HIGH",
    "rule_id": "CKV_AWS_20",
    "title": "Public bucket",
    "resource": "aws_s3_bucket.b",
    "code_snippet": 'resource "aws_s3_bucket" "b" {}',
    "file_type": "terraform",
}


def _patch_transport(monkeypatch, handler):
    """Route the scanner's httpx client through a mock transport."""
    real_client = httpx.AsyncClient

    def _client(*args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _client)


@pytest.mark.asyncio
async def test_http_scanner_parses_contract(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.headers["authorization"] == "Bearer test-token"
        return httpx.Response(200, json=[CONTRACT_FINDING])

    _patch_transport(monkeypatch, handler)
    scanner = HttpScanner(url="http://scanner.local/scan", token="test-token")
    findings = await scanner.scan([SAMPLE])

    assert len(findings) == 1
    assert findings[0].rule_id == "CKV_AWS_20"
    assert findings[0].severity.value == "HIGH"


@pytest.mark.asyncio
async def test_http_scanner_accepts_findings_envelope(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"findings": [CONTRACT_FINDING]})

    _patch_transport(monkeypatch, handler)
    findings = await HttpScanner(url="http://scanner.local/scan").scan([SAMPLE])
    assert len(findings) == 1


@pytest.mark.asyncio
async def test_http_scanner_falls_back_on_server_error(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom")

    _patch_transport(monkeypatch, handler)
    findings = await HttpScanner(url="http://scanner.local/scan").scan([SAMPLE])
    assert findings and {f.file_name for f in findings} == {"main.tf"}
    assert fallback_used.get() is True


@pytest.mark.asyncio
async def test_http_scanner_raises_on_contract_violation(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[{"file_name": "main.tf"}])

    _patch_transport(monkeypatch, handler)
    with pytest.raises(ScannerError):
        await HttpScanner(url="http://scanner.local/scan").scan([SAMPLE])


@pytest.mark.asyncio
async def test_http_scanner_falls_back_on_transport_error(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route to host")

    _patch_transport(monkeypatch, handler)
    findings = await HttpScanner(url="http://scanner.local/scan").scan([SAMPLE])
    assert findings
    assert fallback_used.get() is True


def test_http_scanner_requires_url(monkeypatch):
    """No configured URL must fail fast, not fall back to some other endpoint."""
    from app.core.config import settings

    monkeypatch.setattr(settings, "SCANNER_API_URL", None)
    with pytest.raises(ScannerError):
        HttpScanner(url=None)

    # An explicitly empty URL is a programming error too, regardless of the env.
    with pytest.raises(ScannerError):
        HttpScanner(url="   ")


@pytest.mark.asyncio
async def test_http_scanner_drops_findings_for_unknown_files(monkeypatch):
    def handler(request: httpx.Request) -> httpx.Response:
        bogus = dict(CONTRACT_FINDING, file_name="../../etc/passwd")
        return httpx.Response(200, json=[CONTRACT_FINDING, bogus])

    _patch_transport(monkeypatch, handler)
    findings = await HttpScanner(url="http://scanner.local/scan").scan([SAMPLE])
    assert [f.file_name for f in findings] == ["main.tf"]


@pytest.mark.asyncio
async def test_http_scanner_adapts_service_findings(monkeypatch):
    """Renamed files, UNKNOWN severity and a blank snippet must not lose findings."""
    upload = UploadedFile(name="my stack (1).tf", content=SAMPLE.content, size_bytes=32)

    def handler(request: httpx.Request) -> httpx.Response:
        assert b'filename="upload-0.tf"' in request.content
        item = dict(CONTRACT_FINDING, file_name="upload-0.tf", severity="UNKNOWN", code_snippet="")
        return httpx.Response(200, json={"findings": [item]})

    _patch_transport(monkeypatch, handler)
    findings = await HttpScanner(url="http://scanner.local/scan").scan([upload])

    assert [f.file_name for f in findings] == ["my stack (1).tf"]
    assert findings[0].severity.value == "HIGH"
    assert findings[0].code_snippet == 'resource "aws_s3_bucket" "b" {}'
    assert fallback_used.get() is False


def test_fallback_is_recorded_on_the_scan(client, monkeypatch):
    """A scan served by the built-in checks must not claim to come from the service."""
    from app.core.config import settings
    from app.services.scanner import _build

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="down")

    monkeypatch.setattr(settings, "SCANNER_MODE", "http")
    monkeypatch.setattr(settings, "SCANNER_API_URL", "http://scanner.local/scan")
    _patch_transport(monkeypatch, handler)
    _build.cache_clear()
    try:
        response = client.post("/api/scans", files={"files": ("main.tf", SAMPLE.content, "text/plain")})
    finally:
        _build.cache_clear()

    assert response.status_code in (200, 201), response.text
    assert response.json()["scanner_mode"] == "fallback"
